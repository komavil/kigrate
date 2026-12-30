# SPDX-License-Identifier: AGPL-3.0-or-later
"""Flux de blocs KGR1 et copie locale d'un disque.

Format (identique à celui de l'agent de nœud de kigrate, node_agent.py, qui reste autonome) : en-tête b'KGR1', puis
des enregistrements struct '>BQI' (type, décalage, longueur) : 1 = données brutes (les octets suivent) ; 2 = données
zlib ('>I' taille compressée puis données) ; 3 = zone de zéros (rien ne suit) ; 0 = fin ('>Q' octets décrits).

Empreinte de contrôle (SHA-256), calculée de la même façon à l'émission, à la réception et par la copie locale :
données : '>Q' décalage puis les octets ; zéros : '>QQ' décalage, longueur. Deux copies du même jeu de zones ont donc
la même empreinte, quel que soit le chemin (flux SSH ou copie locale)."""
from __future__ import annotations

import hashlib
import os
import stat
import struct
import zlib

MAGIC = b'KGR1'
REC = struct.Struct('>BQI')
CHUNK = 4 << 20
ZERO = bytes(CHUNK)
CLEN_MAX = CHUNK + (CHUNK >> 6) + 1024      # bloc compressé : jamais plus que la borne zlib d'un bloc incompressible
ZERO_MAX = 1 << 30                          # zone de zéros d'un enregistrement (encode découpe à 1 Gio)


def _dans(attendues: list[tuple[int, int]], off: int, ln: int) -> bool:
    """[off, off+ln) contenu dans une des zones attendues (triées, fusionnées)."""
    import bisect
    i = bisect.bisect_right(attendues, (off, float('inf'))) - 1
    return i >= 0 and attendues[i][0] <= off and off + ln <= attendues[i][1]


def _fusion(zones) -> list[tuple[int, int]]:
    out: list[list[int]] = []
    for a, n in sorted((int(a), int(n)) for a, n in zones):
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], a + n)
        else:
            out.append([a, a + n])
    return [(a, b) for a, b in out]
BLKGETSIZE64 = 0x80081272
BLKZEROOUT = 0x127F


class FluxError(RuntimeError):
    pass


def read_exact(f, n: int) -> bytes:
    b = f.read(n)
    if len(b) != n:
        raise FluxError(f'flux tronqué ({len(b)}/{n} octets)')
    return b


def size_of(fd) -> int:
    st = os.fstat(fd)
    if stat.S_ISBLK(st.st_mode):
        import fcntl
        return struct.unpack('Q', fcntl.ioctl(fd, BLKGETSIZE64, b'\0' * 8))[0]
    return st.st_size


def zero_range(fd, off: int, ln: int, is_blk: bool):
    """Zone remise à zéro : BLKZEROOUT sur un périphérique bloc (désalloue sur un volume fin), écriture de zéros
    sinon (fichier ordinaire)."""
    if is_blk:
        import fcntl
        try:
            fcntl.ioctl(fd, BLKZEROOUT, struct.pack('QQ', off, ln))
            return
        except OSError:
            pass
    end = off + ln
    while off < end:
        n = min(CHUNK, end - off)
        os.pwrite(fd, ZERO[:n], off)
        off += n


def encode(read, extents: list[list[int]], w, compress: bool = False, zero_extents=None, cancel=None,
           progress=None) -> dict:
    """Écrit dans `w` (objet .write) le flux des zones lues par read(décalage, longueur) ; zero_extents : zones
    décrites comme des zéros sans lecture. Renvoie {bytes, sent, zero, sha256}."""
    want = sum(ln for _, ln in extents) + sum(ln for _, ln in zero_extents or [])
    h = hashlib.sha256()
    sent = done = zero = 0
    w.write(MAGIC)
    for off, ln in extents:
        end = off + ln
        while off < end:
            if cancel and cancel():
                raise FluxError('transfert annulé')
            n = min(CHUNK, end - off)
            data = read(off, n)
            if len(data) != n:
                raise FluxError(f'lecture courte à {off}')
            if data == ZERO[:n]:
                w.write(REC.pack(3, off, n))
                h.update(struct.pack('>QQ', off, n))
                zero += n
            else:
                if compress:
                    c = zlib.compress(data, 1)
                    w.write(REC.pack(2, off, n) + struct.pack('>I', len(c)) + c)
                    sent += len(c)
                else:
                    w.write(REC.pack(1, off, n))
                    w.write(data)
                    sent += n
                h.update(struct.pack('>Q', off))
                h.update(data)
            done += n
            off += n
            if progress:
                progress(done, want)
    for off, ln in zero_extents or []:
        end = off + ln
        while off < end:
            if cancel and cancel():
                raise FluxError('transfert annulé')
            n = min(1 << 30, end - off)
            w.write(REC.pack(3, off, n))
            h.update(struct.pack('>QQ', off, n))
            zero += n
            done += n
            off += n
            if progress:
                progress(done, want)
    w.write(REC.pack(0, 0, 0) + struct.pack('>Q', done))
    return {'bytes': done, 'sent': sent, 'zero': zero, 'sha256': h.hexdigest()}


def decode(r, write, zero, size: int, cancel=None, progress=None, attendues=None) -> dict:
    """Lit un flux depuis `r` : write(décalage, octets), zero(décalage, longueur). Refuse une zone hors de [0, size),
    un enregistrement plus grand qu'un bloc (CHUNK ; zéros : 1 Gio), une décompression qui dépasse la taille annoncée
    (bombe zlib) et, si `attendues` est donné ([[début, longueur], …], zones demandées à un pair non fiable), toute
    zone hors de ces zones. Renvoie {bytes, received, zero, sha256}."""
    if read_exact(r, 4) != MAGIC:
        raise FluxError('flux invalide (en-tête)')
    permises = _fusion(attendues) if attendues is not None else None
    h = hashlib.sha256()
    done = recv = zeroed = 0
    while True:
        if cancel and cancel():
            raise FluxError('transfert annulé')
        t, off, ln = REC.unpack(read_exact(r, REC.size))
        if t == 0:
            described = struct.unpack('>Q', read_exact(r, 8))[0]
            break
        if off + ln > size:
            raise FluxError(f'zone {off}+{ln} hors du disque de destination ({size})')
        if t in (1, 2) and not 0 < ln <= CHUNK or t == 3 and not 0 < ln <= ZERO_MAX:
            raise FluxError(f'enregistrement de taille refusée ({ln} octets)')
        if permises is not None and t in (1, 2, 3) and not _dans(permises, off, ln):
            raise FluxError(f'zone {off}+{ln} non demandée : flux refusé')
        if t == 3:
            zero(off, ln)
            zeroed += ln
            h.update(struct.pack('>QQ', off, ln))
        elif t in (1, 2):
            if t == 2:
                clen = struct.unpack('>I', read_exact(r, 4))[0]
                if not 0 < clen <= CLEN_MAX:
                    raise FluxError(f'bloc compressé de taille refusée ({clen} octets)')
                d = zlib.decompressobj()
                try:
                    data = d.decompress(read_exact(r, clen), ln)      # sortie bornée à la taille annoncée
                except zlib.error as e:
                    raise FluxError(f'bloc compressé illisible ({e})') from None
                recv += clen
                if len(data) != ln or d.unconsumed_tail or not d.eof:
                    raise FluxError('bloc compressé de taille inattendue')
            else:
                data = read_exact(r, ln)
                recv += ln
            write(off, data)
            h.update(struct.pack('>Q', off))
            h.update(data)
        else:
            raise FluxError(f'type d\'enregistrement inconnu {t}')
        done += ln
        if progress:
            progress(done, None)
    if described != done:
        raise FluxError(f'flux incomplet ({done}/{described} octets)')
    return {'bytes': done, 'received': recv, 'zero': zeroed, 'sha256': h.hexdigest()}


def pwrite_all(fd, off: int, data: bytes):
    mv = memoryview(data)
    q = 0
    while q < len(data):
        q += os.pwrite(fd, mv[q:], off + q)


def copy_local(src_dev: str, dst_dev: str, extents: list[list[int]], zero_extents=None, cancel=None,
               progress=None) -> dict:
    """Copie les zones de src_dev dans dst_dev (deux disques rattachés à la même appliance) ; mêmes compteurs et même
    empreinte qu'un flux encode → decode. Refuse une destination plus petite que la dernière zone."""
    s = os.open(src_dev, os.O_RDONLY)
    try:
        # disque en écriture ouvert en mode exclusif : monté, LVM ou RAID actif, échange → refusé (EBUSY)
        d = os.open(dst_dev, os.O_WRONLY | (os.O_EXCL if stat.S_ISBLK(os.stat(dst_dev).st_mode) else 0))
    except BaseException:
        os.close(s)
        raise
    try:
        is_blk = stat.S_ISBLK(os.fstat(d).st_mode)
        dsize = size_of(d)
        for o, ln in list(extents) + list(zero_extents or []):
            if o + ln > dsize:
                raise FluxError(f'zone {o}+{ln} hors du disque de destination ({dsize})')
        h = hashlib.sha256()
        done = zero = 0
        want = sum(ln for _, ln in extents) + sum(ln for _, ln in zero_extents or [])
        for off, ln in extents:
            end = off + ln
            while off < end:
                if cancel and cancel():
                    raise FluxError('copie annulée')
                n = min(CHUNK, end - off)
                data = os.pread(s, n, off)
                if len(data) != n:
                    raise FluxError(f'lecture courte sur {src_dev} à {off}')
                if data == ZERO[:n]:
                    zero_range(d, off, n, is_blk)
                    h.update(struct.pack('>QQ', off, n))
                    zero += n
                else:
                    pwrite_all(d, off, data)
                    h.update(struct.pack('>Q', off))
                    h.update(data)
                done += n
                off += n
                if progress:
                    progress(done, want)
        for off, ln in zero_extents or []:
            end = off + ln
            while off < end:
                if cancel and cancel():
                    raise FluxError('copie annulée')
                n = min(1 << 30, end - off)
                zero_range(d, off, n, is_blk)
                h.update(struct.pack('>QQ', off, n))
                zero += n
                done += n
                off += n
                if progress:
                    progress(done, want)
        os.fsync(d)
    finally:
        os.close(s)
        os.close(d)
    return {'bytes': done, 'sent': done - zero, 'zero': zero, 'sha256': h.hexdigest()}


def digest(dev: str, extents: list[list[int]]) -> str:
    """Empreinte des zones d'un disque, calculée comme celle d'un flux : contrôle qu'une réplique a bien reçu ce que
    la source contenait (zones relues des deux côtés). Égale à l'empreinte du flux pour les mêmes `extents` (sans
    zero_extents, découpées autrement)."""
    fd = os.open(dev, os.O_RDONLY)
    h = hashlib.sha256()
    try:
        for off, ln in extents:
            end = off + ln
            while off < end:
                n = min(CHUNK, end - off)
                data = os.pread(fd, n, off)
                if data == ZERO[:n]:
                    h.update(struct.pack('>QQ', off, n))
                else:
                    h.update(struct.pack('>Q', off))
                    h.update(data)
                off += n
    finally:
        os.close(fd)
    return h.hexdigest()
