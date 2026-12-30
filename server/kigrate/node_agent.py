#!/usr/bin/env python3
"""Agent de nœud kigrate : programme autonome (bibliothèque standard seulement) copié par l'appliance sur chaque nœud
Proxmox VE dans /usr/local/lib/kigrate/node_agent.py et lancé par SSH (compte root, clé de l'appliance).

Il ne garde aucun état et n'écoute sur aucun port : chaque commande lit son entrée sur stdin et répond sur stdout.

Flux de blocs (écriture et lecture) : en-tête b'KGR1', puis des enregistrements struct '>BQI' (type, décalage,
longueur) :
  1 = données brutes (longueur octets suivent) ; 2 = données compressées zlib ('>I' taille compressée, puis
  données) ; 3 = zone de zéros (aucune donnée) ; 0 = fin ('>Q' nombre d'octets décrits).

Commandes :
  write DEV                écrit le flux de stdin dans DEV ; pendant l'écriture, lignes JSON {"avance": octets faits} (cinq
                           secondes au moins entre deux) ; dernière ligne : réponse JSON (octets écrits, zéros, empreinte)
  read DEV                 lit les zones de la liste JSON de stdin ([[décalage, longueur], …]) ; flux sur stdout
  hash DEV BLOC            empreintes SHA-256 par bloc des zones de la liste JSON de stdin ; réponse JSON
  size DEV                 taille en octets
  delta thin VG A B        blocs différents entre les volumes fins A et B (thin_delta) ; réponse JSON
  delta zfs DATASET A B    zones écrites / libérées du zvol entre ses instantanés A et B (flux incrémental)
  relay NS HOTE PORT       relais TCP stdin/stdout depuis l'espace de noms réseau NS (tests en réseau isolé)
  ping NS HOTE             ping depuis l'espace de noms réseau NS ; réponse JSON
  dhcp IFACE SERVEUR MAC,IP,PREFIXE…
                           serveur DHCP minimal du réseau de test (lancé dans l'espace de noms de sonde) : chaque VM
                           reçoit l'adresse relevée sur la source pour sa MAC, passerelle = SERVEUR ; rien d'autre
  version                  version de l'agent
"""
import fcntl
import hashlib
import json
import os
import re
import select
import socket
import stat
import struct
import subprocess
import sys
import time
import zlib

VERSION = '3'
MAGIC = b'KGR1'
REC = struct.Struct('>BQI')
BLKGETSIZE64 = 0x80081272
BLKZEROOUT = 0x127F
CHUNK = 4 << 20
PAS_AVANCE = 5.0           # secondes
ZONE = 1 << 30             # mise à zéro : au plus 1 Gio entre deux preuves d'avancement
SYNCHRO = 8 << 30          # données gardées en mémoire par le nœud : écrites tous les 8 Gio, la synchronisation finale reste courte


def size_of(fd) -> int:
    st = os.fstat(fd)
    if stat.S_ISBLK(st.st_mode):
        buf = fcntl.ioctl(fd, BLKGETSIZE64, b'\0' * 8)
        return struct.unpack('Q', buf)[0]
    return st.st_size


def _punch_hole(fd, off: int, ln: int) -> bool:
    """Fichier ordinaire : désalloue la zone (fallocate PUNCH_HOLE | KEEP_SIZE), qui se lit ensuite comme des zéros."""
    import ctypes
    import ctypes.util
    try:
        libc = ctypes.CDLL(ctypes.util.find_library('c'), use_errno=True)
    except OSError:
        return False
    libc.fallocate.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int64, ctypes.c_int64]
    return libc.fallocate(fd, 0x02 | 0x01, off, ln) == 0


def zero_range(fd, off: int, ln: int, is_blk: bool):
    """Met une zone à zéro en la désallouant si possible (BLKZEROOUT sur un volume fin ou un zvol, trou dans un
    fichier) ; écriture de zéros sinon."""
    if is_blk:
        try:
            fcntl.ioctl(fd, BLKZEROOUT, struct.pack('QQ', off, ln))
            return
        except OSError:
            pass
    elif _punch_hole(fd, off, ln):
        return
    z = b'\0' * min(ln, CHUNK)
    while ln > 0:
        n = min(ln, len(z))
        os.pwrite(fd, z[:n], off)
        off += n
        ln -= n


def read_exact(f, n: int) -> bytes:
    b = f.read(n)
    if len(b) != n:
        raise EOFError(f'flux tronqué ({len(b)}/{n} octets)')
    return b


def cmd_write(dev: str):
    inp = sys.stdin.buffer
    if read_exact(inp, 4) != MAGIC:
        raise SystemExit('flux invalide (en-tête)')
    fd = os.open(dev, os.O_WRONLY)
    is_blk = stat.S_ISBLK(os.fstat(fd).st_mode)
    total = size_of(fd)
    h = hashlib.sha256()
    written = zeroed = synchro = 0
    vu = time.monotonic()

    def dire():
        nonlocal vu
        if time.monotonic() - vu >= PAS_AVANCE:
            vu = time.monotonic()
            print(json.dumps({'avance': written + zeroed}), flush=True)
    try:
        while True:
            t, off, ln = REC.unpack(read_exact(inp, REC.size))
            if t == 0:
                described = struct.unpack('>Q', read_exact(inp, 8))[0]
                break
            if off + ln > total:
                raise SystemExit(f'zone hors du volume ({off}+{ln} > {total})')
            if t == 1:
                data = read_exact(inp, ln)
            elif t == 2:
                clen = struct.unpack('>I', read_exact(inp, 4))[0]
                data = zlib.decompress(read_exact(inp, clen))
                if len(data) != ln:
                    raise SystemExit('bloc compressé de taille inattendue')
            elif t == 3:
                h.update(struct.pack('>QQ', off, ln))
                while ln > 0:
                    n = min(ln, ZONE)
                    zero_range(fd, off, n, is_blk)
                    off, ln, zeroed = off + n, ln - n, zeroed + n
                    dire()
                continue
            else:
                raise SystemExit(f'type d\'enregistrement inconnu {t}')
            view = memoryview(data)
            p = 0
            while p < ln:
                p += os.pwrite(fd, view[p:], off + p)
            written += ln
            h.update(struct.pack('>Q', off))
            h.update(data)
            if written - synchro >= SYNCHRO:
                os.fdatasync(fd)
                synchro = written
            dire()
        os.fsync(fd)
    finally:
        os.close(fd)
    print(json.dumps({'ok': True, 'written': written, 'zeroed': zeroed, 'described': described,
                      'sha256': h.hexdigest()}))


def cmd_read(dev: str, compress: bool = False):
    extents = json.loads(sys.stdin.readline())
    out = sys.stdout.buffer
    fd = os.open(dev, os.O_RDONLY)
    total = 0
    zero = bytes(CHUNK)
    h = hashlib.sha256()          # même empreinte que repli.flux.decode : comparée par kigrate à la réception
    try:
        out.write(MAGIC)
        for off, ln in extents:
            end = off + ln
            while off < end:
                n = min(CHUNK, end - off)
                data = os.pread(fd, n, off)
                if len(data) != n:
                    raise SystemExit(f'lecture courte à {off}')
                if data == zero[:n]:
                    out.write(REC.pack(3, off, n))
                    h.update(struct.pack('>QQ', off, n))
                    total += n
                    off += n
                    continue
                h.update(struct.pack('>Q', off))
                h.update(data)
                if compress:
                    c = zlib.compress(data, 1)
                    out.write(REC.pack(2, off, n) + struct.pack('>I', len(c)) + c)
                else:
                    out.write(REC.pack(1, off, n))
                    out.write(data)
                total += n
                off += n
        out.write(REC.pack(0, 0, 0) + struct.pack('>Q', total))
        out.flush()
    finally:
        os.close(fd)
    print(json.dumps({'sha256': h.hexdigest(), 'bytes': total}), file=sys.stderr)


def cmd_hash(dev: str, block: int):
    extents = json.loads(sys.stdin.readline())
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
    print(json.dumps(res))


def parse_thin_delta(xml: str) -> dict:
    """Sortie de « thin_delta -m » → zones en octets : different / right_only = écrites, left_only = libérées."""
    bs = None
    data, free = [], []
    for line in xml.splitlines():
        line = line.strip()
        if line.startswith('<superblock'):
            bs = int(re.search(r'data_block_size="(\d+)"', line).group(1)) * 512
            continue
        m = re.match(r'<(different|right_only|left_only) begin="(\d+)" length="(\d+)"', line)
        if m:
            if bs is None:
                raise RuntimeError('thin_delta : bloc avant le superbloc')
            ext = [int(m.group(2)) * bs, int(m.group(3)) * bs]
            (free if m.group(1) == 'left_only' else data).append(ext)
    return {'data': data, 'free': free, 'granularity': bs}


def _thin_delta(vg: str, lv_a: str, lv_b: str) -> dict:
    """Blocs différents entre deux volumes fins d'un même pool (thin_delta sur un instantané des métadonnées)."""
    def lvs(lv, field):
        return subprocess.run(['lvs', '--noheadings', '-o', field, f'{vg}/{lv}'], capture_output=True, text=True,
                              check=True).stdout.strip()
    pool = lvs(lv_a, 'pool_lv')
    if not pool or pool != lvs(lv_b, 'pool_lv'):
        raise RuntimeError(f'{lv_a} et {lv_b} ne sont pas dans le même pool fin')
    ida, idb = lvs(lv_a, 'thin_id'), lvs(lv_b, 'thin_id')
    dm = '/dev/mapper/' + vg.replace('-', '--') + '-' + pool.replace('-', '--')
    subprocess.run(['dmsetup', 'message', dm + '-tpool', '0', 'reserve_metadata_snap'], check=True,
                   capture_output=True)
    try:
        p = subprocess.run(['thin_delta', '-m', '--snap1', ida, '--snap2', idb, dm + '_tmeta'], capture_output=True,
                           text=True, timeout=3600)
    finally:
        subprocess.run(['dmsetup', 'message', dm + '-tpool', '0', 'release_metadata_snap'], capture_output=True)
    if p.returncode != 0:
        raise RuntimeError(f'thin_delta : {p.stderr.strip()[:400]}')
    return parse_thin_delta(p.stdout)


def _zfs_delta(dataset: str, snap_a: str, snap_b: str) -> dict:
    """Zones écrites (WRITE) et libérées (FREE) d'un zvol entre deux instantanés, lues dans le flux d'envoi
    incrémental (zfs send -i | zstream dump -v) sans transférer les données hors du nœud."""
    send = subprocess.Popen(['zfs', 'send', '-i', f'@{snap_a}', f'{dataset}@{snap_b}'], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    dump = subprocess.Popen(['zstream', 'dump', '-v'], stdin=send.stdout, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    send.stdout.close()
    vol_size = int(subprocess.run(['zfs', 'get', '-Hp', '-o', 'value', 'volsize', dataset], capture_output=True,
                                  text=True, check=True).stdout.strip())
    res = parse_zstream(dump.stdout, vol_size)
    rc1, rc2 = send.wait(), dump.wait()
    if rc1 != 0 or rc2 != 0:
        raise RuntimeError(f'zfs send / zstream : {send.stderr.read().decode(errors="replace").strip()[:400]}')
    return res


def parse_zstream(lines, vol_size: int) -> dict:
    """Lignes de « zstream dump -v » d'un zvol (objet 1 = données) → zones écrites (WRITE) et libérées (FREE) ;
    une libération « jusqu'à la fin » (longueur -1 ou au-delà du volume) est bornée à la taille du volume."""
    data, free = [], []
    w = re.compile(r'^WRITE object = 1 .* offset = (\d+) logical_size = (\d+)')
    f = re.compile(r'^FREE object = 1 offset = (\d+) length = (-?\d+)')
    for line in lines:
        m = w.match(line)
        if m:
            data.append([int(m.group(1)), int(m.group(2))])
            continue
        m = f.match(line)
        if m:
            off, ln = int(m.group(1)), int(m.group(2))
            if ln < 0 or off + ln > vol_size:
                ln = vol_size - off
            if ln > 0:
                free.append([off, ln])
    return {'data': _merge(data), 'free': _merge(free), 'granularity': None}


def _merge(ext):
    out = []
    for off, ln in sorted(ext):
        if out and off <= out[-1][0] + out[-1][1]:
            out[-1][1] = max(out[-1][1], off + ln - out[-1][0])
        else:
            out.append([off, ln])
    return out


ZONES = 400_000            # zones au plus par liste : au-delà, la réponse ne tiendrait plus dans la limite de l'appliance


def borner_zones(data, free, maxi: int = ZONES):
    """Listes raccourcies sans rien perdre : des zones écrites voisines sont réunies (on recopie un peu plus, toujours le
    contenu du volume). Une zone libérée n'est jamais élargie, l'appliance y remet à zéro : les plus petites passent dans les
    zones à recopier."""
    data, free = _merge(data), _merge(free)
    if len(free) > maxi:
        free.sort(key=lambda z: -z[1])
        data, free = _merge(data + [list(z) for z in free[maxi:]]), sorted(free[:maxi])
    ecart = 32 << 10
    while len(data) > maxi:
        ecart *= 2
        out = []
        for off, ln in data:
            if out and off - (out[-1][0] + out[-1][1]) <= ecart:
                out[-1][1] = off + ln - out[-1][0]
            else:
                out.append([off, ln])
        data = out
    return data, free


def cmd_delta(kind: str, a: str, b: str, c: str):
    """delta thin VG LV_A LV_B | delta zfs DATASET SNAP_A SNAP_B → {"data": [...], "free": [...]}"""
    res = _thin_delta(a, b, c) if kind == 'thin' else _zfs_delta(a, b, c)
    res['data'], res['free'] = borner_zones(res['data'], res['free'])
    print(json.dumps(res))


def _netns(ns: str) -> list[str]:
    return ['ip', 'netns', 'exec', ns] if ns and ns != '-' else []


def cmd_relay(ns: str, host: str, port: int):
    """Relais : se réexécute dans l'espace de noms, puis copie stdin → socket et socket → stdout."""
    if ns != '-' and os.environ.get('KIGRATE_IN_NS') != ns:
        os.environ['KIGRATE_IN_NS'] = ns
        os.execvp('ip', _netns(ns) + [sys.executable, os.path.abspath(__file__), 'relay', '-', host, str(port)])
    s = socket.create_connection((host, port), timeout=10)
    s.settimeout(None)
    i, o = sys.stdin.buffer.raw, sys.stdout.buffer.raw
    sockets = [s, i]
    while True:
        r, _, _ = select.select(sockets, [], [], 300)
        if not r:
            break
        if s in r:
            b = s.recv(65536)
            if not b:
                break
            o.write(b)
        if i in r:
            b = os.read(i.fileno(), 65536)
            if not b:
                s.shutdown(socket.SHUT_WR)
                sockets = [s]
                continue
            s.sendall(b)


def cmd_ping(ns: str, host: str):
    p = subprocess.run(_netns(ns) + ['ping', '-q', '-c', '3', '-W', '2', '-i', '0.3', host], capture_output=True,
                       text=True)
    rtt = None
    for line in p.stdout.splitlines():
        if 'min/avg/max' in line:
            rtt = float(line.split('=')[1].split('/')[1])
    print(json.dumps({'ok': p.returncode == 0, 'rtt_ms': rtt, 'output': p.stdout[-400:]}))


DHCP_MAGIC = b'\x63\x82\x53\x63'


def _dhcp_options(raw: bytes) -> dict[int, bytes]:
    out, i = {}, 0
    while i < len(raw):
        code = raw[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        if i + 1 >= len(raw):
            break
        ln = raw[i + 1]
        out[code] = raw[i + 2:i + 2 + ln]
        i += 2 + ln
    return out


def dhcp_reply(req: bytes, leases: dict[str, tuple[str, int]], server: str) -> bytes | None:
    """Réponse à une requête DHCP (RFC 2131) : OFFER à un DISCOVER, ACK (ou NAK si l'adresse demandée n'est pas la
    sienne) à un REQUEST, pour les seules MAC de leases {mac: (ip, préfixe)} ; None sinon."""
    if len(req) < 240 or req[0] != 1 or req[236:240] != DHCP_MAGIC:
        return None
    mac = ':'.join(f'{b:02x}' for b in req[28:34])
    if mac not in leases:
        return None
    opts = _dhcp_options(req[240:])
    kind = (opts.get(53) or b'\x00')[0]
    ip, prefix = leases[mac]
    if kind == 1:
        rtype = 2
    elif kind == 3:
        wanted = opts.get(50) or req[12:16]
        rtype = 5 if wanted in (socket.inet_aton(ip), b'\x00\x00\x00\x00') else 6
    else:
        return None
    mask = (0xffffffff << (32 - prefix)) & 0xffffffff
    head = bytearray(240)
    head[0:4] = bytes([2, 1, 6, 0])
    head[4:8] = req[4:8]                          # xid
    head[10:12] = req[10:12]                      # drapeaux (diffusion)
    if rtype != 6:
        head[16:20] = socket.inet_aton(ip)        # yiaddr
        head[20:24] = socket.inet_aton(server)    # siaddr
    head[28:44] = req[28:44]                      # chaddr
    head[236:240] = DHCP_MAGIC
    o = bytes([53, 1, rtype]) + bytes([54, 4]) + socket.inet_aton(server)
    if rtype != 6:
        o += bytes([51, 4]) + (3600).to_bytes(4, 'big') + bytes([1, 4]) + mask.to_bytes(4, 'big') \
            + bytes([3, 4]) + socket.inet_aton(server)
    return bytes(head) + o + b'\xff'


def cmd_dhcp(iface: str, server: str, specs: list[str]):
    leases = {}
    for sp in specs:
        mac, ip, prefix = sp.split(',')
        leases[mac.lower()] = (ip, int(prefix))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode())
    s.bind(('', 67))
    while True:
        req, _ = s.recvfrom(4096)
        rep = dhcp_reply(req, leases, server)
        if rep:
            s.sendto(rep, ('255.255.255.255', 68))


def main(argv):
    if not argv:
        raise SystemExit(__doc__)
    c = argv[0]
    if c == 'version':
        print(VERSION)
    elif c == 'write':
        cmd_write(argv[1])
    elif c == 'read':
        cmd_read(argv[1], compress=len(argv) > 2 and argv[2] == 'zlib')
    elif c == 'hash':
        cmd_hash(argv[1], int(argv[2]))
    elif c == 'size':
        fd = os.open(argv[1], os.O_RDONLY)
        print(size_of(fd))
        os.close(fd)
    elif c == 'delta':
        cmd_delta(argv[1], argv[2], argv[3], argv[4])
    elif c == 'relay':
        cmd_relay(argv[1], argv[2], int(argv[3]))
    elif c == 'ping':
        cmd_ping(argv[1], argv[2])
    elif c == 'dhcp':
        cmd_dhcp(argv[1], argv[2], argv[3:])
    else:
        raise SystemExit(f'commande inconnue : {c}')


if __name__ == '__main__':
    main(sys.argv[1:])
