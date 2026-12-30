"""TLS vers les hyperviseurs : certificat comparé à l'empreinte approuvée à CHAQUE poignée de main, avant tout envoi et avant
toute lecture ; aucune attente sans fin."""
from __future__ import annotations

import contextlib
import hashlib
import ssl
import threading
import time

POIGNEE = 30             # secondes : poignée de main TLS


_borne = threading.local()


@contextlib.contextmanager
def limite(duree: float, octets: int | None = None):
    """Durée et taille totales de ce que ce fil lit sur ses connexions épinglées, en-têtes compris : le délai d'une lecture ne
    suffit pas, un serveur qui envoie un octet de temps en temps le repousse sans fin."""
    avant = getattr(_borne, 'v', None)
    _borne.v = [time.monotonic() + duree, octets]
    try:
        yield
    finally:
        _borne.v = avant


def _compter(n: int = 0):
    b = getattr(_borne, 'v', None)
    if b is None:
        return
    if time.monotonic() > b[0]:
        raise TimeoutError('réponse trop lente')
    if b[1] is not None:
        b[1] -= n
        if b[1] < 0:
            raise OSError('réponse trop grosse')


class _Epingle(ssl.SSLSocket):
    def recv(self, *a, **k):
        _compter()
        d = super().recv(*a, **k)
        _compter(len(d))
        return d

    def recv_into(self, *a, **k):
        _compter()
        n = super().recv_into(*a, **k)
        _compter(n)
        return n

    def do_handshake(self, block=False):
        delai = self.gettimeout()
        self.settimeout(min(delai or POIGNEE, POIGNEE))
        super().do_handshake(block)
        if hashlib.sha256(self.getpeercert(binary_form=True) or b'').hexdigest().upper() != self.context.empreinte:
            raise ssl.SSLCertVerificationError('certificat différent de l\'empreinte épinglée')
        self.settimeout(delai or self.context.delai)


def contexte_epingle(empreinte: str, delai: float = 600) -> ssl.SSLContext:
    """empreinte : SHA-256 en hexadécimal. delai : attente maximale d'une réponse, si l'appelant n'en fixe pas."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE              # remplacé par la comparaison d'empreinte
    ctx.sslsocket_class = _Epingle
    ctx.empreinte, ctx.delai = empreinte.replace(':', '').upper(), delai
    return ctx
