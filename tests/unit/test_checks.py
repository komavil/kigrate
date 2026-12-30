"""Contrôles de fin de test / de bascule contre des serveurs locaux (SSH, TCP, HTTPS, RDP)."""
import datetime
import socket
import ssl
import struct
import threading

from kigrate import checks


def serveur(handler):
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    s.listen(4)

    def boucle():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=handler, args=(c,), daemon=True).start()
    threading.Thread(target=boucle, daemon=True).start()
    return s, s.getsockname()[1]


def test_ssh_et_tcp():
    def h(c):
        c.sendall(b'SSH-2.0-OpenSSH_test\r\n')
        c.close()
    s, port = serveur(h)
    t = checks.Direct()
    r = checks.check_ssh(t, '127.0.0.1', port)
    assert r['ok'] and r['detail'].startswith('SSH-2.0')
    assert checks.check_tcp(t, '127.0.0.1', port)['ok']
    s.close()
    libre = socket.socket()
    libre.bind(('127.0.0.1', 0))
    port_ferme = libre.getsockname()[1]
    libre.close()                                   # port réservé puis rendu, personne n'écoute
    assert not checks.check_tcp(t, '127.0.0.1', port_ferme)['ok']


def test_https_code_et_certificat(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'controle.exemple')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key())
            .serial_number(1).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30)).sign(k, hashes.SHA256()))
    (tmp_path / 'c.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / 'k.pem').write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                      serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / 'c.pem', tmp_path / 'k.pem')

    def h(c):
        try:
            t = ctx.wrap_socket(c, server_side=True)
            t.recv(4096)
            t.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n')
            t.close()
        except (OSError, ssl.SSLError):
            c.close()
    s, port = serveur(h)
    r = checks.check_https(checks.Direct(), '127.0.0.1', port)
    s.close()
    assert r['ok'], r
    assert r['http_code'] == 200 and r['certificate']['subject_cn'] == 'controle.exemple'


def test_rdp_refus():
    def h(c):
        c.recv(64)
        neg = struct.pack('<BBHI', 0x03, 0x00, 8, 0x05)                   # RDP_NEG_FAILURE
        x224 = bytes([len(neg) + 6, 0xD0, 0, 0, 0, 0, 0]) + neg
        c.sendall(struct.pack('>BBH', 3, 0, 4 + len(x224)) + x224)
        c.close()
    s, port = serveur(h)
    r = checks.check_rdp(checks.Direct(), '127.0.0.1', port)
    s.close()
    assert not r['ok'] and 'refusée' in r['detail']


def test_reponse_octet_par_octet_bornee(monkeypatch):
    """Une machine qui répond un octet à la fois n'immobilise pas le contrôle."""
    h = [0.0]
    monkeypatch.setattr(checks.time, 'monotonic', lambda: h[0])

    class Lent:
        n = 0

        def settimeout(self, t): pass

        def close(self): pass

        def recv(self, _):
            self.n += 1
            h[0] += 7
            return b'x'
    l = Lent()

    class T:
        def connect(self, *a, **k): return l
    assert not checks.check_ssh(T(), '192.0.2.10')['ok'] and l.n <= 4


def test_certificat_illisible_est_un_echec(monkeypatch):
    class S:
        def getpeercert(self, binary_form): return b'x'
        def close(self): pass

    class T:
        def connect(self, *a, **k): return S()
    monkeypatch.setattr(checks, '_wrap_tls', lambda s, h, **k: s)
    monkeypatch.setattr(checks, '_cert_info', lambda d: (_ for _ in ()).throw(RuntimeError('version')))
    assert checks.check_https(T(), '192.0.2.10')['ok'] is False
