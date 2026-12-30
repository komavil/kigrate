"""Chemin de données : envoi de zones d'un disque local (disque source rattaché à l'appliance) vers un volume d'un
nœud Proxmox, et réception d'un flux du nœud vers un disque local (réplication inverse).

Format du flux : celui de node_agent et de la bibliothèque commune repli.flux (en-tête KGR1, enregistrements données / zlib / zéros / fin). Les zones de
zéros ne transitent pas (parcimonie conservée : le volume cible reçoit une mise à zéro, BLKZEROOUT, qui désalloue
sur un zvol ou un volume LVM-thin)."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shlex
import stat
import subprocess
import threading
import time

from . import sshnode
from .node_agent import BLKZEROOUT, CHUNK, MAGIC, REC, read_exact, size_of, zero_range  # noqa: F401
from .repli import flux
from .repli.zones import complement, intersect, merge, total  # noqa: F401 - zones : bibliothèque commune repli

ZERO = bytes(CHUNK)


class TransferError(RuntimeError):
    pass


class _Erreurs(threading.Thread):
    """Messages de l'agent de nœud, lus au fil de l'eau (un tube plein bloquerait le transfert) : 1 Mio au plus, au-delà
    l'agent est arrêté."""

    def __init__(self, p):
        super().__init__(daemon=True, name='kigrate-erreurs')
        self.p, self.b = p, b''
        self.start()

    def run(self):
        while d := self.p.stderr.read1(65536):
            self.b += d
            if len(self.b) > 1 << 20:
                self.p.kill()
                return

    def texte(self) -> bytes:
        self.join(60)
        return self.b


INACTIF = 3600                   # secondes sans un octet ni un avancement : le nœud ne répond plus


class _Garde(threading.Thread):
    """Arrête l'agent de nœud quand l'opération est annulée ou que plus rien n'avance : une lecture ou une écriture bloquée sur
    un nœud muet ne rend jamais la main d'elle-même."""

    def __init__(self, p, cancel):
        super().__init__(daemon=True, name='kigrate-garde')
        self.p, self.cancel, self.raison, self.fini, self.vu = p, cancel, None, threading.Event(), time.monotonic()
        self.start()

    def signe(self, *_):
        self.vu = time.monotonic()

    def run(self):
        while not self.fini.wait(1):
            if self.cancel and self.cancel():
                self.raison = 'transfert annulé'
            elif time.monotonic() - self.vu > INACTIF:
                self.raison = 'transfert arrêté : le nœud ne répond plus'
            if self.raison:
                self.p.kill()
                return


@contextlib.contextmanager
def _surveiller(p, cancel):
    g = _Garde(p, cancel)
    try:
        yield g
    except (OSError, RuntimeError, ValueError):
        if g.raison:
            raise TransferError(g.raison) from None
        raise
    finally:
        g.fini.set()
        if p.poll() is None:
            p.kill()
            p.wait()


def _suivre(sortie, avance, lue: list, maxi: int) -> None:
    """Sortie de l'agent de nœud pendant l'écriture : chaque {"avance": n} plus grand que le précédent prouve que le nœud
    écrit encore (remise à zéro d'une grande zone, où plus rien ne transite). La dernière ligne est la réponse. Un agent
    d'une version précédente n'envoie que la réponse."""
    vu = -1
    for ligne in iter(lambda: sortie.readline(65536), b''):
        if not ligne.strip():
            continue
        lue[:] = [ligne]
        try:
            n = json.loads(ligne)['avance']
        except (ValueError, KeyError, TypeError):
            continue
        if type(n) is int and vu < n <= maxi:
            vu = n
            if avance:
                avance()


def push(src_dev: str, extents: list[list[int]], host: str, dst_dev: str, progress=None, cancel=None,
         compress: bool = False, zero_extents: list[list[int]] | None = None, avance=None) -> dict:
    """Lit les zones de src_dev et les écrit dans dst_dev sur le nœud host ; zero_extents : zones remises à zéro
    sans lecture (zones non allouées de la source lors d'une copie complète sur une cible déjà remplie).
    avance() : appelé quand le nœud a vraiment écrit ou remis à zéro. Renvoie les compteurs et l'empreinte. Flux encodé par la bibliothèque commune (repli.flux)."""
    p = sshnode.popen(host, ' '.join(shlex.quote(x) for x in ('python3', sshnode.AGENT_PATH, 'write', dst_dev)),
                      stdin=subprocess.PIPE,
                      stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    with _surveiller(p, cancel) as garde:
        def pas(*x):
            garde.signe()
            if progress:
                progress(*x)

        def ecrit():
            garde.signe()
            if avance:
                avance()
        return _push(p, src_dev, extents, host, pas, cancel, compress, zero_extents, ecrit)


def _push(p, src_dev, extents, host, progress, cancel, compress, zero_extents, avance) -> dict:
    erreurs = _Erreurs(p)
    t0 = time.time()
    lue: list[bytes] = []
    fd = os.open(src_dev, os.O_RDONLY)
    try:
        suivi = threading.Thread(target=_suivre, args=(p.stdout, avance, lue, total(extents) + total(zero_extents or [])), daemon=True, name='kigrate-suivi')
        suivi.start()
        try:
            res = flux.encode(lambda off, n: os.pread(fd, n, off), extents, p.stdin, compress=compress,
                              zero_extents=zero_extents, cancel=cancel, progress=progress)
        except flux.FluxError as e:
            raise TransferError(str(e).replace('lecture courte', f'lecture courte sur {src_dev}')) from None
        p.stdin.close()
        while suivi.is_alive():                      # le nœud finit d'écrire : durée libre, annulation possible
            if cancel and cancel():
                raise TransferError('transfert annulé')
            suivi.join(1)
        err = erreurs.texte()
        rc = p.wait(timeout=600)
    except BrokenPipeError:
        err = erreurs.texte()
        p.wait(timeout=60)
        raise TransferError(f'écriture sur {host} interrompue : {err.decode(errors="replace").strip()[:400]}')
    except BaseException:
        p.kill()
        raise
    finally:
        os.close(fd)
    if rc != 0:
        raise TransferError(f'écriture sur {host} en échec ({rc}) : {err.decode(errors="replace").strip()[:400]}')
    try:
        got = json.loads(lue[0])
        got['sha256']
    except (IndexError, ValueError, KeyError, TypeError):
        raise TransferError(f'écriture sur {host} : réponse de l\'agent absente') from None
    if got['sha256'] != res['sha256']:
        raise TransferError(f'empreinte du transfert différente ({got["sha256"]} reçu, {res["sha256"]} envoyé)')
    dt = max(time.time() - t0, 1e-3)
    return {'bytes': res['bytes'], 'sent': res['sent'], 'zero': res['zero'], 'seconds': round(dt, 2),
            'mib_s': round(res['bytes'] / dt / 2 ** 20, 1), 'sha256': res['sha256']}


def pull(host: str, src_dev: str, extents: list[list[int]], dst_dev: str, progress=None, cancel=None,
         compress: bool = True) -> dict:
    """Lit les zones de src_dev sur le nœud et les écrit dans dst_dev (local). Flux décodé par repli.flux."""
    p = sshnode.popen(host, ' '.join(shlex.quote(x) for x in ('python3', sshnode.AGENT_PATH, 'read', src_dev)
                                     + (('zlib',) if compress else ())),
                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    with _surveiller(p, cancel) as garde:
        def pas(fait, demande):
            if fait > demande:                           # une zone demandée une fois est renvoyée une fois
                raise TransferError(f'lecture sur {host} : le nœud envoie plus que les zones demandées')
            garde.signe()
            if progress:
                progress(fait, demande)
        return _pull(p, host, extents, dst_dev, pas, cancel)


def _pull(p, host, extents, dst_dev, progress, cancel) -> dict:
    erreurs = _Erreurs(p)
    try:
        p.stdin.write((json.dumps(extents) + '\n').encode())
        p.stdin.close()
    except BrokenPipeError:
        p.kill()
        raise TransferError(f'lecture sur {host} interrompue : {erreurs.texte().decode(errors="replace").strip()[:300]}') from None
    fd = os.open(dst_dev, os.O_WRONLY)
    is_blk = stat.S_ISBLK(os.fstat(fd).st_mode)
    dsize = size_of(fd)
    demande = total(extents)
    t0 = time.time()
    try:
        try:
            # flux d'un nœud : seules les zones demandées sont acceptées, enregistrements bornés (repli.flux)
            res = flux.decode(p.stdout, lambda off, data: flux.pwrite_all(fd, off, data),
                              lambda off, ln: zero_range(fd, off, ln, is_blk), dsize, cancel=cancel,
                              progress=lambda done, _w: progress(done, demande),
                              attendues=extents)
        except flux.FluxError as e:
            msg = str(e)
            if 'en-tête' in msg:
                msg = f'flux de {host} invalide : {erreurs.texte().decode(errors="replace")[:300]}'
            raise TransferError(msg) from None
        os.fsync(fd)
    except BaseException:
        p.kill()
        raise
    finally:
        os.close(fd)
    err = erreurs.texte()
    rc = p.wait(timeout=60)
    if rc != 0:
        raise TransferError(f'lecture sur {host} en échec : {err.decode(errors="replace")[:400]}')
    try:
        fin = json.loads(err.decode().strip().splitlines()[-1])
    except (ValueError, IndexError):
        raise TransferError(f'lecture sur {host} : empreinte de l\'agent absente') from None
    if fin.get('sha256') != res['sha256'] or fin.get('bytes') != res['bytes']:
        raise TransferError(f'empreinte du transfert différente ({fin.get("sha256")} annoncé, {res["sha256"]} reçu)')
    dt = max(time.time() - t0, 1e-3)
    return {'bytes': res['bytes'], 'received': res['received'], 'zero': res['zero'], 'seconds': round(dt, 2),
            'mib_s': round(res['bytes'] / dt / 2 ** 20, 1)}


def local_hashes(dev: str, extents: list[list[int]], block: int) -> list[list]:
    fd = os.open(dev, os.O_RDONLY)
    res = []
    try:
        for off, ln in extents:
            end = off + ln
            while off < end:
                n = min(block, end - off)
                res.append([off, n, hashlib.sha256(os.pread(fd, n, off)).hexdigest()])
                off += n
    finally:
        os.close(fd)
    return res
