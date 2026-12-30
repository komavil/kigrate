# SPDX-License-Identifier: AGPL-3.0-or-later
"""Commandes du service kigrate, lancées sous son compte. Appliance : par le moteur root commun (kigrate-ctl, ksocle.appliance).
Image Docker : `docker compose exec kigrate kigrate-ctl …`.

  kigrate-ctl enroll-code [--new] | reset-admin | version | coupure …   secours, communs (ksocle.admin.ctl)
  kigrate-ctl tls ADRESSE [NOMS…]     nouveau certificat autosigné (image Docker)
  kigrate-ctl serve [--host H] [--port P]   service HTTPS (image Docker)
  kigrate-ctl sante                   état du service (HEALTHCHECK de l'image Docker)"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import ipaddress
import os
import sys

from . import __version__, config


def certificat(adresse: str, noms: list[str]) -> str:
    """Certificat autosigné (RSA 3072, 5 ans), SAN = adresse et noms ; renvoie l'empreinte SHA-256."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    cle = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    san = []
    for n in dict.fromkeys([adresse, *noms]):
        try:
            san.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            san.append(x509.DNSName(n))
    nom = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, adresse),
                     x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'kigrate')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(nom).issuer_name(nom).public_key(cle.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=5 * 365))
            .add_extension(x509.SubjectAlternativeName(san), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(cle, hashes.SHA256()))
    os.makedirs(os.path.dirname(config.TLS_CERT), exist_ok=True)
    fd = os.open(config.TLS_KEY + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    with open(config.TLS_CERT + '.tmp', 'wb') as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    os.replace(config.TLS_KEY + '.tmp', config.TLS_KEY)
    os.replace(config.TLS_CERT + '.tmp', config.TLS_CERT)
    h = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest().upper()
    return ':'.join(h[i:i + 2] for i in range(0, 64, 2))


def servir(hote: str, port: int) -> None:
    import uvicorn

    from . import app
    if not os.path.exists(config.TLS_CERT):
        sys.exit(f'{config.TLS_CERT} absent : python3 -m kigrate.cli tls <adresse>')
    uvicorn.run(app.creer(), host=hote, port=port, ssl_certfile=config.TLS_CERT, ssl_keyfile=config.TLS_KEY,
                proxy_headers=False, server_header=False, log_level='info', timeout_keep_alive=30)


def sante(port: int = 8443) -> int:
    """HEALTHCHECK de l'image Docker : l'interface répond en HTTPS (certificat autosigné, boucle locale) et se dit saine."""
    import http.client
    import ssl
    c = http.client.HTTPSConnection('127.0.0.1', port, timeout=4, context=ssl._create_unverified_context())
    try:
        c.request('GET', '/api/v1/health')
        code = c.getresponse().status
    except Exception as e:  # noqa: BLE001 - toute panne est la même réponse
        print(e, file=sys.stderr)
        return 1
    finally:
        c.close()
    return 0 if code == 200 else 1


def destination_configuration():
    """Destination de la sauvegarde de kigrate, pour la copie de la configuration signée ; None si aucune n'est réglée."""
    from . import sauvegarde
    return sauvegarde.destination_configuration()


def main(argv=None) -> int:
    a = list(sys.argv[1:] if argv is None else argv)
    if a[:1] in (['serve'], ['tls'], ['sante']):
        p = argparse.ArgumentParser(prog='kigrate-ctl', description=f'kigrate {__version__}')
        s = p.add_subparsers(dest='cmd', required=True)
        x = s.add_parser('serve')
        x.add_argument('--host', default='0.0.0.0')
        x.add_argument('--port', type=int, default=443)
        x = s.add_parser('tls')
        x.add_argument('adresse')
        x.add_argument('noms', nargs='*')
        s.add_parser('sante')
        o = p.parse_args(a)
        if o.cmd == 'serve':
            servir(o.host, o.port)
        elif o.cmd == 'tls':
            print('empreinte SHA-256 :', certificat(o.adresse, o.noms))
        else:
            return sante()
        return 0
    from ksocle.admin.ctl import secours
    return secours('kigrate', '', base='kigrate.sqlite', donnees=config.VAR, argv=a, version=__version__,
                   ouvrir=destination_configuration)


if __name__ == '__main__':
    sys.exit(main())
