"""Contrôles après démarrage (fin de test, fin de bascule, retour) : ping automatique, puis contrôles cochés dans le
plan — RDP (port 3389, négociation, TLS, début de l'authentification NLA), HTTPS (code HTTP et certificat), SSH
(bannière), ports TCP personnalisés. Aucun compte ni mot de passe n'est présenté à la machine contrôlée, et chaque
réponse est bornée en taille et en durée.

En production, l'appliance contacte la VM directement. En test, la VM est dans un réseau isolé sans route : les
contrôles passent par l'espace de noms réseau de sonde du nœud Proxmox (ping lancé dans l'espace de noms, connexions
TCP relayées par l'agent de nœud sur le canal SSH), sans rien ouvrir vers la production."""
from __future__ import annotations

import hashlib
import json
import os
import select
import shlex
import socket
import ssl
import struct
import subprocess
import time

from . import sshnode


# ---------------------------------------------------------------------------------------------- transports
class Direct:
    label = 'direct'

    def ping(self, host: str) -> dict:
        p = subprocess.run(['ping', '-q', '-c', '3', '-W', '2', '-i', '0.3', host], capture_output=True, text=True)
        rtt = None
        for l in p.stdout.splitlines():
            if 'min/avg/max' in l:
                rtt = float(l.split('=')[1].split('/')[1])
        return {'ok': p.returncode == 0, 'rtt_ms': rtt}

    def connect(self, host: str, port: int, timeout: float = 8):
        s = socket.create_connection((host, port), timeout=timeout)
        s.settimeout(timeout)
        return s


class _RelaySock:
    """Objet « socket » minimal au-dessus du relais SSH de l'agent de nœud (stdin / stdout)."""

    def __init__(self, proc, timeout):
        self.p = proc
        self.timeout = timeout
        self._buf = b''

    def settimeout(self, t):
        self.timeout = t

    def sendall(self, b: bytes):
        fd, fin = self.p.stdin.fileno(), time.monotonic() + self.timeout
        os.set_blocking(fd, False)                       # machine qui ne lit rien : le tube plein ne bloque pas le contrôle
        while b:
            if not select.select([], [fd], [], max(0.0, fin - time.monotonic()))[1]:
                raise socket.timeout('délai dépassé (relais)')
            b = b[os.write(fd, b):]

    send = sendall

    def recv(self, n: int) -> bytes:
        r, _, _ = select.select([self.p.stdout], [], [], self.timeout)
        if not r:
            raise socket.timeout('délai dépassé (relais)')
        return os.read(self.p.stdout.fileno(), n)

    def close(self):
        try:
            self.p.stdin.close()
        except OSError:
            pass
        self.p.kill()
        self.p.wait(timeout=10)

    def shutdown(self, *_):
        pass


class Isolated:
    """Contrôles depuis l'espace de noms réseau de sonde d'un nœud Proxmox (réseau de test isolé)."""

    def __init__(self, node_host: str, netns: str):
        self.node = node_host
        self.ns = netns
        self.label = f'réseau isolé ({netns} sur {node_host})'

    def ping(self, host: str) -> dict:
        return json.loads(sshnode.agent(self.node, f'ping {self.ns} {shlex.quote(host)}', timeout=60))

    def connect(self, host: str, port: int, timeout: float = 8):
        p = sshnode.popen(self.node, f'python3 {sshnode.AGENT_PATH} relay {self.ns} {shlex.quote(host)} {int(port)}',
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
        return _RelaySock(p, timeout)


REPONSE = 20           # secondes : durée totale d'une réponse, même envoyée octet par octet par la machine
RECU = 4 << 20         # octets lus au plus par contrôle


class _Borne:
    """Connexion vers la machine contrôlée, durée totale limitée (TLS compris)."""

    def __init__(self, sock, attente: float = 8):
        self.sock, self.attente, self.fin = sock, attente, time.monotonic() + REPONSE
        self.recu = 0

    def _delai(self):
        reste = self.fin - time.monotonic()
        if reste <= 0:
            raise socket.timeout(f'réponse incomplète après {REPONSE} s')
        self.sock.settimeout(min(self.attente, reste))

    def recv(self, n: int) -> bytes:
        self._delai()
        d = self.sock.recv(n)
        self.recu += len(d)
        if self.recu > RECU:
            raise ConnectionError('réponse trop grosse')
        return d

    def sendall(self, b: bytes):
        self._delai()
        self.sock.sendall(b)

    def close(self):
        self.sock.close()


def _wrap_tls(sock, host: str, anciens: bool = False):
    """TLS au-dessus d'une connexion ou du relais (MemoryBIO). anciens : TLS 1.0 admis (vieux Windows migré ; rien de
    confidentiel n'est envoyé)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if anciens:
        ctx.set_ciphers('DEFAULT:@SECLEVEL=0')
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(inc, out, server_hostname=host)

    def pump_out():
        d = out.read()
        if d:
            sock.sendall(d)
    while True:
        try:
            obj.do_handshake()
            pump_out()
            break
        except ssl.SSLWantReadError:
            pump_out()
            d = sock.recv(65536)
            if not d:
                raise ConnectionError('connexion fermée pendant TLS')
            inc.write(d)
    return _BioTLS(obj, inc, out, sock)


class _BioTLS:
    def __init__(self, obj, inc, out, sock):
        self.obj, self.inc, self.out, self.sock = obj, inc, out, sock

    def getpeercert(self, binary_form=False):
        return self.obj.getpeercert(binary_form)

    def version(self):
        return self.obj.version()

    def sendall(self, b):
        self.obj.write(b)
        d = self.out.read()
        if d:
            self.sock.sendall(d)

    def recv(self, n):
        while True:
            try:
                return self.obj.read(n)
            except ssl.SSLWantReadError:
                o = self.out.read()                  # réponse de TLS lui-même (renégociation, changement de clé)
                if o:
                    self.sock.sendall(o)
                d = self.sock.recv(65536)
                if not d:
                    return b''
                self.inc.write(d)

    def close(self):
        self.sock.close()


def _cert_info(der: bytes) -> dict:
    from cryptography import x509
    c = x509.load_der_x509_certificate(der)
    try:
        cn = c.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value[:200]
    except IndexError:
        cn = ''
    nb = getattr(c, 'not_valid_after_utc', None) or c.not_valid_after
    return {'subject_cn': cn, 'issuer': c.issuer.rfc4514_string()[:200], 'not_after': nb.isoformat(),
            'expired': nb.timestamp() < time.time(), 'sha256': hashlib.sha256(der).hexdigest()}


# ---------------------------------------------------------------------------------------------- contrôles
def check_ping(t, host: str) -> dict:
    r = t.ping(host)
    return {'kind': 'ping', 'target': host, 'ok': bool(r.get('ok')),
            'detail': f'rtt {r.get("rtt_ms")} ms' if r.get('ok') else 'aucune réponse'}


def check_tcp(t, host: str, port: int) -> dict:
    t0 = time.time()
    try:
        s = t.connect(host, port)
        if isinstance(s, _RelaySock):
            # le relais n'ouvre la connexion qu'au premier octet échangé ; une lecture courte révèle un refus
            try:
                s.settimeout(1.5)
                b = s.recv(1)
                if b == b'' and s.p.poll() is not None:
                    raise ConnectionRefusedError('connexion refusée')
            except socket.timeout:
                pass
        s.close()
        return {'kind': 'tcp', 'target': f'{host}:{port}', 'ok': True,
                'detail': f'port ouvert ({(time.time() - t0) * 1000:.0f} ms)'}
    except OSError as e:
        return {'kind': 'tcp', 'target': f'{host}:{port}', 'ok': False, 'detail': f'port fermé ou filtré ({e})'}


def check_ssh(t, host: str, port: int = 22) -> dict:
    s = None
    try:
        s = _Borne(t.connect(host, port))
        b = b''
        while b'\n' not in b and len(b) < 512:
            d = s.recv(256)
            if not d:
                break
            b += d
        banner = b.decode(errors='replace').strip()
        return {'kind': 'ssh', 'target': f'{host}:{port}', 'ok': banner.startswith('SSH-'),
                'detail': banner[:120] or 'aucune bannière'}
    except OSError as e:
        return {'kind': 'ssh', 'target': f'{host}:{port}', 'ok': False, 'detail': str(e)}
    finally:
        if s is not None:
            s.close()


def check_https(t, host: str, port: int = 443, path: str = '/', expect: list[int] | None = None) -> dict:
    expect = expect or [200, 301, 302, 303, 401, 403]
    brut = None
    try:
        brut = _Borne(t.connect(host, port))
        s = _wrap_tls(brut, host)
        cert = _cert_info(s.getpeercert(binary_form=True))
        s.sendall(f'GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: kigrate-controle\r\nConnection: close\r\n\r\n'
                  .encode())
        b = b''
        while b'\r\n' not in b and len(b) < 4096:
            d = s.recv(4096)
            if not d:
                break
            b += d
        line = b.split(b'\r\n', 1)[0].decode(errors='replace')
        code = int(line.split()[1]) if line.startswith('HTTP/') and len(line.split()) > 1 else None
        ok = code in expect and not cert['expired']
        return {'kind': 'https', 'target': f'https://{host}:{port}{path}', 'ok': ok,
                'detail': f'HTTP {code}, certificat « {cert["subject_cn"]} » jusqu\'au {cert["not_after"][:10]}'
                          + (' (expiré)' if cert['expired'] else ''), 'http_code': code, 'certificate': cert}
    except Exception as e:  # noqa: BLE001 - certificat ou réponse illisible compris : échec du contrôle
        return {'kind': 'https', 'target': f'https://{host}:{port}{path}', 'ok': False, 'detail': str(e)}
    finally:
        if brut is not None:
            brut.close()


def _x224_request(protocols: int) -> bytes:
    neg = struct.pack('<BBHI', 0x01, 0x00, 8, protocols)               # RDP_NEG_REQ
    x224 = bytes([len(neg) + 6, 0xE0, 0, 0, 0, 0, 0]) + neg              # CR TPDU
    return struct.pack('>BBH', 3, 0, 4 + len(x224)) + x224               # TPKT


def _der(b: bytes) -> tuple[int, bytes, bytes] | None:
    """Premier élément DER de b : (étiquette, contenu, suite) ; None s'il est incomplet."""
    if len(b) < 2:
        return None
    n, p = b[1], 2
    if n & 0x80:
        k = n & 0x7F
        if not 1 <= k <= 4:
            raise ValueError('réponse CredSSP mal formée')
        if len(b) < 2 + k:
            return None
        n, p = int.from_bytes(b[2:2 + k], 'big'), 2 + k
    if n > TSREQUEST_MAX:
        raise ValueError('réponse CredSSP trop grosse')
    return (b[0], b[p:p + n], b[p + n:]) if len(b) >= p + n else None


TSREQUEST_MAX = 65536
# TSRequest (MS-CSSP 2.2.1, version 6) dont negoTokens porte un NEGOTIATE NTLM (MS-NLMP 2.2.1.1) sans domaine ni poste :
# premier message de toute authentification NLA, envoyé avant tout compte
_NTLM_NEGOTIATE = b'NTLMSSP\0' + struct.pack('<II', 1, 0xE2088297) + bytes(16) + bytes([10, 0, 0x63, 0x45, 0, 0, 0, 15])


def _tsrequest(jeton: bytes) -> bytes:
    def el(t: int, c: bytes) -> bytes:
        return bytes([t, len(c)]) + c                                    # longueurs < 128 : forme courte
    return el(0x30, el(0xA0, b'\x02\x01\x06') + el(0xA1, el(0x30, el(0x30, el(0xA0, el(0x04, jeton))))))


def _nla_repond(s) -> bool:
    """Premier échange CredSSP, sans compte : True si le service répond par un défi ou par un code d'erreur, False s'il
    ferme la connexion (NTLM coupé sur une version de Windows qui n'envoie pas de code d'erreur)."""
    s.sendall(_tsrequest(_NTLM_NEGOTIATE))
    b = b''
    while (e := _der(b)) is None:
        try:
            d = s.recv(4096)
        except (ConnectionResetError, ssl.SSLEOFError, ssl.SSLZeroReturnError):
            d = b''
        if not d:
            if b:
                raise ValueError('réponse CredSSP mal formée')
            return False
        b += d
    if e[0] != 0x30:
        raise ValueError('réponse CredSSP mal formée')
    suite, vus = e[1], set()
    while suite:
        x = _der(suite)
        if x is None:
            raise ValueError('réponse CredSSP mal formée')
        vus.add(x[0])
        suite = x[2]
    if not vus & {0xA1, 0xA4}:                                            # negoTokens, errorCode
        raise ValueError('réponse CredSSP sans défi ni code d\'erreur')
    return True


def check_rdp(t, host: str, port: int = 3389) -> dict:
    """Négociation X.224, TLS, puis premier message de l'authentification NLA. Aucun compte : à la fin d'une ouverture
    de session CredSSP, le client remet le mot de passe en clair au serveur (MS-CSSP 3.1.5, authInfo), et la réponse
    NTLM qui précède se prête à une recherche hors ligne ; une machine contrôlée ne doit recevoir ni l'un ni l'autre."""
    res = {'kind': 'rdp', 'target': f'{host}:{port}'}
    s = None
    try:
        s = _Borne(t.connect(host, port, timeout=10), 10)
        s.sendall(_x224_request(0x03))                                    # TLS | CredSSP (HYBRID)
        b = b''
        while len(b) < 19:
            d = s.recv(19 - len(b))
            if not d:
                break
            b += d
        if len(b) < 19 or b[0] != 3:
            return {**res, 'ok': False, 'detail': 'réponse X.224 invalide'}
        typ, _, _, proto = struct.unpack('<BBHI', b[11:19])
        if typ == 0x03:
            return {**res, 'ok': False, 'detail': f'négociation refusée (code {proto})'}
        nla = bool(proto & 0x02)
        if proto & 0x03:
            s = _wrap_tls(s, host, anciens=True)
        if not nla:
            return {**res, 'ok': True, 'nla': False, 'detail': 'RDP répond, NLA non proposé'}
        if _nla_repond(s):
            return {**res, 'ok': True, 'nla': True, 'nla_verifie': True, 'detail': 'RDP répond, NLA (CredSSP) en service'}
        return {**res, 'ok': True, 'nla': True,
                'detail': 'RDP répond, NLA exigé ; connexion fermée par le serveur au début de l\'authentification '
                          '(NTLM désactivé ?) : NLA non vérifié'}
    except Exception as e:  # noqa: BLE001 - tout refus (TLS, réseau, réponse illisible) est un échec du contrôle
        return {**res, 'ok': False, 'detail': f'{type(e).__name__} : {str(e)[:200]}'}
    finally:
        if s is not None:
            s.close()


def run_checks(t, ip: str, wanted: dict, retries: int = 30, delay: float = 5) -> list[dict]:
    """Ping automatique (attendu jusqu'à retries × delay s), puis contrôles cochés : rdp, https, ssh, tcp."""
    out = []
    t0 = time.time()
    r = None
    for _ in range(retries):
        r = check_ping(t, ip)
        if r['ok']:
            break
        time.sleep(delay)
    r['seconds'] = round(time.time() - t0, 1)
    out.append(r)
    if wanted.get('rdp'):
        r = _until(lambda: check_rdp(t, ip))
        for _ in range(3):                           # connexion fermée : Windows encore en train de démarrer, peut-être
            if not (r['ok'] and r.get('nla') and not r.get('nla_verifie')):
                break
            time.sleep(delay)
            r = _until(lambda: check_rdp(t, ip))
        out.append(r)
    if wanted.get('https'):
        h = wanted['https'] if isinstance(wanted['https'], dict) else {}
        out.append(_until(lambda: check_https(t, ip, int(h.get('port', 443)), h.get('path', '/'))))
    if wanted.get('ssh'):
        out.append(_until(lambda: check_ssh(t, ip, 22)))
    for p in wanted.get('tcp') or []:
        out.append(_until(lambda p=p: check_tcp(t, ip, int(p))))
    return out


def _until(fn, tries: int = 12, delay: float = 5) -> dict:
    r = fn()
    for _ in range(tries - 1):
        if r['ok']:
            break
        time.sleep(delay)
        r = fn()
    return r
