# SPDX-License-Identifier: AGPL-3.0-or-later
"""Envoi de virtio-win-guest-tools.exe, exécuté en administrateur dans les VM Windows : identité redemandée, accord lié à
l'empreinte et à usage unique, taille limitée, rien de gardé d'un envoi coupé, chaque envoi au journal."""
import asyncio
import hashlib
import os

import pytest
from starlette.requests import ClientDisconnect

from kigrate import administration, app as appmod, config, db, sauvegarde
from outils_admin import autre
from test_sauvegarde import MDP, connecter, propre  # noqa: F401 - fixture

ANCIEN = b'MZ ancien'
BON = b'MZ' + b'\x01' * 1_200_000


def empreinte(b):
    return hashlib.sha256(b).hexdigest()


def fichiers():
    return sorted(os.listdir(config.OUTILS))


def garde():
    return open(os.path.join(config.OUTILS, 'virtio-win-guest-tools.exe'), 'rb').read()


def journal():
    return [(r['objet'], r['resultat']) for r in db.q("SELECT objet, resultat FROM socle_audit WHERE action='outils.virtio' ORDER BY id")]


def accord(c, contenu=BON, confirmation=MDP):
    return c.post('/api/v1/tools/virtio/accord', json={'sha256': empreinte(contenu), 'confirmation': confirmation})


def envoyer(c, ticket, contenu=BON):
    return c.post('/api/v1/tools/virtio', params={'ticket': ticket}, content=contenu)


@pytest.fixture()
def c(propre):  # noqa: F811
    appmod._virtio_accords.clear()
    os.makedirs(config.OUTILS)
    with open(os.path.join(config.OUTILS, 'virtio-win-guest-tools.exe'), 'wb') as f:
        f.write(ANCIEN)
    return connecter()


def test_envoi_confirme(c):
    r = envoyer(c, accord(c).json()['ticket'])
    assert r.status_code == 200 and r.json() == {'sha256': empreinte(BON), 'size': len(BON)}
    assert garde() == BON and fichiers() == ['virtio-win-guest-tools.exe', 'virtio-win-guest-tools.exe.sha256']
    assert c.get('/api/v1/appliance').json()['virtio_tools']['sha256'] == empreinte(BON)
    assert journal() == [(f'sha256={empreinte(BON)} octets={len(BON)}', 'ok')]


def test_session_volee_ne_depose_rien(c):
    """Session ouverte sans le mot de passe du compte."""
    for preuve in (None, '', 'faux'):
        r = accord(c, confirmation=preuve)
        assert r.status_code == 401 and r.json()['key'] == 'auth.reauth'
    assert c.post('/api/v1/tools/virtio', content=BON).status_code == 403
    assert envoyer(c, 'invente').status_code == 403
    assert autre(c).post('/api/v1/tools/virtio/accord', json={'sha256': empreinte(BON), 'confirmation': MDP}).status_code == 401
    assert garde() == ANCIEN and fichiers() == ['virtio-win-guest-tools.exe']


def test_accord_lie_au_fichier_et_a_usage_unique(c, monkeypatch):
    autre_ = b'MZ' + b'\x02' * 1_200_000
    ticket = accord(c).json()['ticket']
    assert envoyer(c, ticket, autre_).status_code == 400
    assert garde() == ANCIEN and fichiers() == ['virtio-win-guest-tools.exe']
    assert envoyer(c, ticket).status_code == 403                                   # déjà servi
    ticket = accord(c).json()['ticket']
    appmod._virtio_accords[ticket]['fin'] = 0
    assert envoyer(c, ticket).status_code == 403                                   # expiré
    assert journal() == [("refusé : le fichier reçu n'a pas l'empreinte annoncée", 'echec')]


@pytest.mark.parametrize('annoncee', [True, False], ids=['taille annoncee', 'par morceaux'])
def test_trop_gros(c, monkeypatch, annoncee):
    monkeypatch.setattr(appmod, 'VIRTIO_MAX', 1 << 20)
    corps = BON if annoncee else (BON[i:i + 65536] for i in range(0, len(BON), 65536))
    r = envoyer(c, accord(c).json()['ticket'], corps)
    assert r.status_code == 413 and garde() == ANCIEN and fichiers() == ['virtio-win-guest-tools.exe']


def test_pas_un_executable(c):
    for contenu in (b'MZ court', b'PK' + b'\x00' * 1_200_000):
        assert envoyer(c, accord(c, contenu).json()['ticket'], contenu).status_code == 400
    assert garde() == ANCIEN and fichiers() == ['virtio-win-guest-tools.exe']


class Coupee:
    """Requête dont le navigateur s'en va au milieu de l'envoi."""
    headers, cookies, client = {}, {}, None

    async def stream(self):
        yield BON[:700_000]
        assert os.path.exists(os.path.join(config.OUTILS, 'virtio-win-guest-tools.exe.part')) or os.path.exists(
            os.path.join(sauvegarde.IMPORT, 'x.kbak.partiel'))
        raise ClientDisconnect


def test_envoi_coupe(c):
    ticket = accord(c).json()['ticket']
    u = administration.Identite('admin', 'admin', 'local')
    with pytest.raises(appmod.HTTPException):
        asyncio.run(appmod.tools_virtio(Coupee(), ticket, u))
    assert garde() == ANCIEN and fichiers() == ['virtio-win-guest-tools.exe']
    assert journal() == [('envoi coupé, fichier partiel effacé', 'echec')]
    assert envoyer(c, accord(c).json()['ticket']).status_code == 200                # verrou rendu


def test_sauvegarde_envoyee_coupee(c):
    with pytest.raises(ClientDisconnect):
        asyncio.run(appmod._recevoir(Coupee(), 'x.kbak'))
    assert os.listdir(sauvegarde.IMPORT) == []


def test_reste_d_un_arret_brutal_efface_au_demarrage(c):
    open(os.path.join(config.OUTILS, 'virtio-win-guest-tools.exe.part'), 'wb').close()
    sauvegarde.nettoyer_temporaires()
    assert fichiers() == ['virtio-win-guest-tools.exe']
