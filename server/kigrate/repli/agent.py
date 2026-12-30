# SPDX-License-Identifier: AGPL-3.0-or-later
"""Écrivain de flux KGR1 côté cible (mandataire distant d'une réplique) : lit un flux sur stdin et l'écrit dans un
disque rattaché à cette machine ; réponse JSON (octets, zéros, empreinte) sur stdout.

    python3 -I <chemin>/repli/agent.py write DEV      écrit le flux de stdin dans DEV
    python3 -I <chemin>/repli/agent.py read DEV       zones de la liste JSON (1re ligne de stdin) en flux sur stdout
    python3 -I <chemin>/repli/agent.py size DEV       taille de DEV en octets
    python3 -I <chemin>/repli/agent.py digest DEV     empreinte des zones de la liste JSON de stdin

Bibliothèque standard seulement ; DEV doit être un disque rattaché par hot-add (/dev/disk/by-id/wwn-0x…) : tout
autre chemin est refusé (pas d'écriture arbitraire par ce point d'entrée). L'écriture ouvre le disque en mode exclusif
(O_EXCL) : un disque monté, membre d'un volume LVM ou d'un RAID actif, ou utilisé en échange (le disque système du
mandataire) est refusé par le noyau (EBUSY) ; un disque qui porte les étiquettes d'une appliance du socle commun
(<ÉTIQUETTE>-ESP, -CONF, -DATA…) est refusé aussi.

Installation sur le mandataire (exécuté en root ou par sudo) : agent.py et le dossier repli/ appartiennent à root,
non modifiables par le groupe ni les autres (0755 / 0644), hors du dossier personnel du compte SSH ; l'agent le
vérifie avant d'importer quoi que ce soit (sinon le compte SSH deviendrait root en modifiant flux.py). Règle sudoers
exacte (compte dédié, ex. kastel-pca) :
    kastel-pca ALL=(root) NOPASSWD: /usr/bin/python3 -I /opt/repli/repli/agent.py *
L'agent de nœud de kigrate
(node_agent.py, copié sur les nœuds Proxmox VE) reste autonome et parle le même format."""
from __future__ import annotations

import json
import os
import re
import stat
import sys

ICI = os.path.dirname(os.path.realpath(__file__))
PARENT = os.path.dirname(ICI)


def _proprietes_sures(chemins: list[str]) -> None:
    """Exécuté par root : chaque fichier et dossier, jusqu'à la racine, appartient à root et n'est modifiable ni par
    le groupe ni par les autres."""
    for c in chemins:
        st = os.stat(c)
        if st.st_uid != 0 or st.st_mode & 0o022:
            raise SystemExit(f'agent refusé : {c} doit appartenir à root et ne pas être modifiable par le groupe ni '
                             'les autres (0755 / 0644)')


if os.geteuid() == 0:
    _ch = [os.path.join(ICI, f) for f in sorted(os.listdir(ICI)) if f.endswith('.py')]
    d = ICI
    while True:
        _ch.append(d)
        if d == os.path.dirname(d):
            break
        d = os.path.dirname(d)
    _proprietes_sures(_ch)

sys.path.insert(0, PARENT)   # -I : dossier parent explicite (contrôlé ci-dessus quand l'agent tourne en root)

from repli import flux  # noqa: E402

ETIQUETTE_SOCLE = re.compile(r'^[A-Z][A-Z0-9]{1,15}[-_](ESP|CONF|DATA|ISO|SYS|SYSTEME|ROOT|BOOT|A|B)$')
ZONES_MAX = 1_000_000

DISQUE = re.compile(r'^/dev/disk/by-id/wwn-0x[0-9a-f]{16,32}$')


def _disque(dev: str) -> str:
    if not DISQUE.fullmatch(dev) or not stat.S_ISBLK(os.stat(dev).st_mode):
        raise SystemExit(f'disque refusé : {dev} (disque rattaché attendu, /dev/disk/by-id/wwn-0x…)')
    return dev


def _etiquettes(dev: str) -> set[str]:
    import subprocess
    try:
        p = subprocess.run(['lsblk', '-n', '-r', '-o', 'LABEL,PARTLABEL', dev], capture_output=True, text=True,
                           timeout=30)
        q = subprocess.run(['blkid', '-p', '-o', 'export', dev], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise SystemExit(f'disque refusé : étiquettes illisibles ({e})') from None
    if p.returncode or q.returncode not in (0, 2):
        raise SystemExit('disque refusé : étiquettes illisibles (lsblk / blkid en échec)')
    out = {x.replace('\\x20', ' ') for x in p.stdout.split() if x}
    out |= {ligne.split('=', 1)[1] for ligne in q.stdout.splitlines() if ligne.startswith(('LABEL=', 'PART_ENTRY_NAME='))}
    return out


def _zones(v, size: int | None = None) -> list[list[int]]:
    """Zones reçues : liste de [début, longueur] entiers, bornées au disque, nombre limité."""
    if not isinstance(v, list) or len(v) > ZONES_MAX:
        raise SystemExit('zones invalides')
    out = []
    for z in v:
        if not (isinstance(z, list) and len(z) == 2 and all(type(x) is int for x in z)):
            raise SystemExit('zones invalides')
        a, n = z
        if a < 0 or n <= 0 or (size is not None and a + n > size):
            raise SystemExit('zone hors du disque')
        out.append([a, n])
    return out


def cmd_write(dev: str, inp=None, out=None, controle_etiquettes: bool = True) -> dict:
    inp = inp or sys.stdin.buffer
    if controle_etiquettes and stat.S_ISBLK(os.stat(dev).st_mode):
        e = {x for x in _etiquettes(dev) if ETIQUETTE_SOCLE.fullmatch(x)}
        if e:
            raise SystemExit(f'disque refusé : disque d\'une appliance ({", ".join(sorted(e))})')
    try:
        fd = os.open(dev, os.O_WRONLY | (os.O_EXCL if stat.S_ISBLK(os.stat(dev).st_mode) else 0))
    except OSError as e:
        raise SystemExit(f'disque refusé : {dev} en cours d\'utilisation sur cette machine ({e.strerror})') from None
    try:
        is_blk = stat.S_ISBLK(os.fstat(fd).st_mode)
        res = flux.decode(inp, lambda off, data: flux.pwrite_all(fd, off, data),
                          lambda off, ln: flux.zero_range(fd, off, ln, is_blk), flux.size_of(fd))
        os.fsync(fd)
    finally:
        os.close(fd)
    r = {'ok': True, 'written': res['bytes'] - res['zero'], 'zeroed': res['zero'], 'described': res['bytes'],
         'sha256': res['sha256']}
    print(json.dumps(r), file=out or sys.stdout)
    return r


def cmd_read(dev: str, inp=None, out=None) -> dict:
    """Première ligne de stdin : {"extents": [[début, longueur], …], "zero": [[…]], "compress": bool} ; flux KGR1
    des zones sur stdout (réplication inverse : lecture du disque d'un instantané rattaché au mandataire)."""
    inp = inp or sys.stdin.buffer
    out = out or sys.stdout.buffer
    try:
        req = json.loads(inp.readline() or b'{}')
    except ValueError:
        raise SystemExit('requête invalide') from None
    if not isinstance(req, dict):
        raise SystemExit('requête invalide')
    fd = os.open(dev, os.O_RDONLY)
    try:
        size = flux.size_of(fd)
        ext = _zones(req.get('extents') or [], size)
        zeros = _zones(req.get('zero') or [], size)
        res = flux.encode(lambda off, n: os.pread(fd, n, off), ext, out, compress=req.get('compress') is True,
                          zero_extents=zeros or None)
    finally:
        os.close(fd)
    out.flush()
    return res


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] not in ('write', 'read', 'size', 'digest'):
        print(__doc__, file=sys.stderr)
        return 2
    dev = _disque(argv[1])
    if argv[0] == 'write':
        cmd_write(dev)
    elif argv[0] == 'read':
        r = cmd_read(dev)
        print(json.dumps({'sha256': r['sha256'], 'bytes': r['bytes']}), file=sys.stderr)
    elif argv[0] == 'size':
        fd = os.open(dev, os.O_RDONLY)
        try:
            print(flux.size_of(fd))
        finally:
            os.close(fd)
    else:
        try:
            brut = json.loads(sys.stdin.readline())
        except ValueError:
            raise SystemExit('requête invalide') from None
        fd = os.open(dev, os.O_RDONLY)
        try:
            size = flux.size_of(fd)
        finally:
            os.close(fd)
        print(json.dumps({'sha256': flux.digest(dev, _zones(brut, size))}))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except flux.FluxError as e:
        raise SystemExit(str(e)) from None
