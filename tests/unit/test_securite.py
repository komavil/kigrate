# SPDX-License-Identifier: AGPL-3.0-or-later
"""Page Sécurité du socle dans kigrate : CVE des deux images (socle et kigrate), droits, accord réseau, import hors ligne,
coupure automatique de l'interface."""
import json
import os
import time

import pytest
from anyio.from_thread import start_blocking_portal
from ksocle import coupure as kcoupure

from kigrate import cli, config, db, sauvegarde
from outils_admin import autre, client as ouvrir, compte, entrer, poser, vider

MDP = 'mot de passe assez long'

BASE = {'openssl': {'CVE-2026-0001': {'description': 'faille <b>x</b>', 'releases': {'trixie': {
            'status': 'resolved', 'fixed_version': '3.5.9', 'urgency': 'high'}}}},
        'samba': {'CVE-2026-0002': {'description': 'faille samba', 'releases': {'trixie': {
            'status': 'open', 'urgency': 'high'}}}}}


@pytest.fixture()
def client():
    vider()
    c = ouvrir()
    poser('admin', MDP)
    assert entrer(c, MDP).status_code == 200
    return c


@pytest.fixture()
def deux(monkeypatch, client):
    """Inventaire simulé : openssl dans le socle, smbclient dans l'image de kigrate."""
    from ksocle import cve
    db.x("DELETE FROM setting WHERE k LIKE 'securite%'")
    monkeypatch.setattr(cve, 'inventaire_dpkg', lambda *a: [cve.paquet('debian', 'libssl3t64', '3.5.1', 'openssl', '3.5.1', 'dpkg')])
    monkeypatch.setattr(cve, 'inventaire_image', lambda *a: [cve.paquet('debian', 'smbclient', '4.22.1', 'samba', '4.22.1', 'dpkg')])
    monkeypatch.setattr(cve, 'release_systeme', lambda *a: 'trixie')
    s = client.socle.securite
    monkeypatch.setattr(s.client, 'telecharger', lambda *a, **k: pytest.fail('accès réseau sans accord'))
    # une seule boucle pour toutes les requêtes, comme le service : sinon le contrôle lancé en tâche de fond est annulé
    # avec la boucle de la requête d'import
    with start_blocking_portal() as client.portal:
        yield s
    client.portal = None


def attendre(s):
    for _ in range(200):
        if not s.en_cours and not s._verrou.locked():
            return
        time.sleep(0.02)
    pytest.fail('contrôle non terminé')


def test_import_controle_et_image_de_chaque_faille(client, deux):
    r = client.post('/api/v1/security/import?filename=debian.json', content=json.dumps(BASE).encode())
    assert r.status_code == 200, r.text
    attendre(deux)
    d = client.get('/api/v1/security').json()
    par = {c['id']: c for c in d['resultat']['constats']}
    assert par['CVE-2026-0001']['images'] == ['socle'] and par['CVE-2026-0002']['images'] == ['appli']
    assert d['resultat']['en_ligne'] is False


def test_accord_reseau_desactive_par_defaut_et_audite(client, deux, monkeypatch):
    lignes = []
    monkeypatch.setattr(sauvegarde, '_syslog', lambda m, *a: lignes.append(m))
    assert client.get('/api/v1/security').json()['reglages']['actif'] is False
    assert client.put('/api/v1/security/settings', json={'debian_url': 'http://127.0.0.1/x'}).status_code == 422
    r = client.put('/api/v1/security/settings', json={'actif': True})
    assert r.status_code == 200 and client.get('/api/v1/security').json()['reglages']['consenti_par']
    for _ in range(200):                                              # écrit par un fil à part
        if any('acteur=admin' in x for x in lignes):
            break
        time.sleep(0.02)
    assert any('acteur=admin' in x for x in lignes)


def test_session_exigee(client, deux):
    t = autre(client)
    for m, u in (('GET', ''), ('PUT', '/settings'), ('POST', '/check'), ('POST', '/import'), ('DELETE', '/import/debian'),
                 ('GET', '/cutoff'), ('PUT', '/cutoff'), ('POST', '/cutoff/check'), ('POST', '/cutoff/test-email')):
        assert t.request(m, '/api/v1/security' + u, json={}).status_code == 401, u
    assert client.post('/api/v1/security/check', headers={'X-Requested-With': ''}).status_code == 403


def test_controle_manuel_limite(client, deux, monkeypatch):
    monkeypatch.setattr(deux, '_controler', lambda *a: {})
    assert client.post('/api/v1/security/check').status_code == 202
    attendre(deux)
    assert client.post('/api/v1/security/check').status_code == 429


def test_import_illisible(client, deux):
    r = client.post('/api/v1/security/import?filename=x', content=b'pas du json')
    assert r.status_code == 422 and 'format non reconnu' in r.json()['detail']
    assert client.delete('/api/v1/security/import/autre').status_code in (404, 422)


# ---------------------------------------------------------------------------------------------- coupure automatique
def couper():
    """État écrit par le service quand une faille d'un module de connexion est confirmée."""
    d = os.path.join(config.VAR, 'securite')
    os.makedirs(d, exist_ok=True)
    c = kcoupure.Coupure(config.VAR, appli='kigrate')
    c.couper([{'id': 'CVE-2026-0003', 'module': 'PyJWT', 'version': '2.10.1', 'severite': 'critique', 'corrigee': '2.10.2',
               'alias': [], 'score': 9.8}])


def test_interface_coupee_puis_rouverte_a_la_console(client, deux, monkeypatch, capsys):
    assert client.get('/api/v1/security').status_code == 200
    couper()
    r = client.get('/api/v1/plans')
    assert r.status_code == 503 and r.json()['key'] == 'securite.coupure'
    for u in ('/', '/api/v1/health', '/static/app.js', '/api/v1/setup/status', '/api/docs'):
        assert client.get(u).status_code == 503, u
    capsys.readouterr()
    assert cli.main(['coupure', 'etat']) == 0
    assert json.loads(capsys.readouterr().out)['declencheurs'][0]['id'] == 'CVE-2026-0003'
    monkeypatch.setattr(kcoupure, 'console_locale', lambda *a, **k: False)
    assert cli.main(['coupure', 'retablir', '--qui', 'exploitant-exemple']) != 0        # pas en SSH
    monkeypatch.setattr(kcoupure, 'console_locale', lambda *a, **k: True)
    assert cli.main(['coupure', 'retablir', '--qui', 'exploitant-exemple']) == 0
    assert client.get('/api/v1/plans').status_code == 200
    lignes = client.socle.audit.lister('', 50)['entrees']
    assert any(x['action'] == 'security.cutoff_restored' and x['acteur'] == 'exploitant-exemple' for x in lignes)


# ---------------------------------------------------------------------------------------------- accès scellés et restauration
def test_compte_restaure_scelle_ou_ancien_garde(client, monkeypatch):
    """Sauvegarde restaurée par l'administrateur : son compte devient celui que la machine garde ; en échec, alerte et motif."""
    s, vus = client.socle, []
    garde = type('Garde', (), {'adopter': lambda self: vus.append('scellé'), 'alerter': lambda self, *a: vus.append(a[:2])})()
    monkeypatch.setattr(s, 'garde', garde)
    assert s.apres_restauration(0) is None and vus == ['scellé'] and compte()['utilisateur'] == 'admin'
    monkeypatch.setattr(type(garde), 'adopter', lambda self: 1 / 0)
    assert 'division' in s.apres_restauration(0) and vus[-1] == ('acces-restauration', 'danger')
