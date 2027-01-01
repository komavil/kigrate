# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compte administrateur unique (règle commune des appliances), porté par le socle (ksocle.admin) : connexion par mot de passe,
double authentification facultative, premier accès par code de premier accès, compte des propriétés OVF, secours de la console."""
import re

import pytest
from ksocle.admin.acces import verifier_mdp

from kigrate import administration, cli
from outils_admin import assistant, autre, client as ouvrir, code, compte, entrer, oublier_codes, poser, routes, vider

MDP = 'mot de passe assez long'


@pytest.fixture()
def client():
    vider()
    return ouvrir()


def lire_code():
    return administration.en_service().acces.lire_secret('enroll-code')


def test_mot_de_passe_hache(client):
    poser('admin', 'un mot de passe long')
    h = compte()['hash']
    assert h.startswith('scrypt$15$8$1$') and 'un mot de passe long' not in h
    assert verifier_mdp('un mot de passe long', h) and not verifier_mdp('autre', h)


def test_regles_du_compte(client):
    ses = client.post('/api/v1/setup/start', json={'code': lire_code()}).json()['session']
    for u, m in (('Admin', MDP), ('admin', 'court')):            # majuscule, trop court
        r = client.post('/api/v1/setup/account', json={'session': ses, 'username': u, 'password': m, 'confirmation': m})
        assert r.status_code in (400, 422), r.text
    assert compte() is None


def test_connexion_session_et_csrf(client):
    assert client.get('/api/v1/me').status_code == 401
    assert client.get('/api/v1/setup/status').json()['needs_enrollment'] is True
    poser('admin', MDP)
    assert entrer(client, 'faux mot de passe').status_code == 401
    r = entrer(client, MDP)
    assert r.status_code == 200 and r.json()['ok'] is True
    ck = r.headers['set-cookie'].lower()
    assert 'httponly' in ck and 'secure' in ck and 'samesite=strict' in ck
    me = client.get('/api/v1/me').json()
    assert me['utilisateur'] == 'admin' and me['role'] == 'admin'
    # sans l'en-tête X-Requested-With (formulaire d'un autre site) : refusé ; avec : accepté
    assert client.post('/api/v1/sessions/inconnue/cancel', headers={'X-Requested-With': ''}).status_code == 403
    assert client.post('/api/v1/sessions/inconnue/cancel').status_code == 200


def test_changement_de_mot_de_passe_ferme_les_autres_sessions(client):
    poser('admin', MDP)
    entrer(client, MDP)
    b = autre(client)
    entrer(b, MDP)
    vole = dict(b.cookies)
    r = client.post('/api/v1/me/password', json={'current': MDP, 'password': 'nouveau mot de passe long',
                                                  'confirmation': 'nouveau mot de passe long'})
    assert r.status_code == 200
    assert b.get('/api/v1/me').status_code == 401 and vole
    assert client.get('/api/v1/me').status_code == 200                # celle qui a changé le mot de passe reste ouverte


def test_echecs_repetes_bloques(client):
    poser('admin', MDP)
    for _ in range(5):
        entrer(client, 'faux mot de passe')
    assert entrer(client, MDP).status_code == 429


def test_compte_du_deploiement_avec_totp(client, monkeypatch, tmp_path):
    """Compte des propriétés de déploiement, donné au service par le système : fichier lu une fois."""
    (tmp_path / 'mdp').write_text('mot de passe ovf long\n')
    for k, v in (('USER', 'kigrate-admin'), ('TOTP', '1'), ('PASSWORD_FILE', str(tmp_path / 'mdp'))):
        monkeypatch.setenv(f'KIGRATE_ADMIN_{k}', v)
    vider()
    client = ouvrir()
    assert compte()['totp_etat'] == 'pending'
    # première connexion : QR code à enregistrer, pas de session
    r = entrer(client, 'mot de passe ovf long', 'kigrate-admin').json()
    assert r['etape'] == 'totp_enrolement' and r['qr_svg'].startswith('<svg') and 'otpauth://totp/' in r['otpauth']
    assert 'issuer=kigrate' in r['otpauth'] and client.get('/api/v1/me').status_code == 401
    assert client.post('/api/v1/auth/totp', json={'ticket': r['ticket'], 'code': '000000'}).status_code == 401
    assert client.post('/api/v1/auth/totp', json={'ticket': r['ticket'], 'code': code(r['totp_secret'])}).status_code == 200
    assert client.get('/api/v1/me').json()['totp'] is True
    # connexions suivantes : le code est exigé, et ne sert qu'une fois
    client.cookies.clear()
    r2 = entrer(client, 'mot de passe ovf long', 'kigrate-admin').json()
    assert r2['etape'] == 'totp' and client.get('/api/v1/me').status_code == 401
    assert entrer(client, 'mot de passe ovf long', 'kigrate-admin', '123456').status_code == 401
    oublier_codes()
    c = code(r['totp_secret'])
    assert entrer(client, 'mot de passe ovf long', 'kigrate-admin', c).json()['ok'] is True
    assert entrer(client, 'mot de passe ovf long', 'kigrate-admin', c).status_code == 401


def test_assistant_premier_demarrage_avec_totp(client, monkeypatch):
    assert compte() is None
    c = lire_code()
    assert re.fullmatch(r'[0-9A-F]{4}(-[0-9A-F]{4}){3}', c)
    s = client.get('/api/v1/setup/status').json()
    assert s['needs_enrollment'] is True and s['admin_user'] == 'kigrate-admin' and s['restore'] is True
    assert s['steps'] == ['code', 'account', 'totp', 'sauvegarde', 'done'] and s['access_methods'] == []
    r = client.post('/api/v1/setup/start', json={'code': 'AAAA-BBBB-CCCC-DDDD'})
    assert r.status_code == 401 and r.json()['key'] == 'enrol.code_faux'
    ses = client.post('/api/v1/setup/start', json={'code': c.lower()}).json()['session']
    base = {'session': ses, 'username': 'kigrate-admin', 'password': MDP}
    r = client.post('/api/v1/setup/account', json={**base, 'confirmation': 'autre chose longue'})
    assert r.json()['key'] == 'compte.mdp_differents' and compte() is None
    r = client.post('/api/v1/setup/account', json={**base, 'confirmation': MDP, 'totp': True}).json()
    assert r['qr_svg'].startswith('<svg') and len(r['totp_secret']) >= 32 and r['otpauth'].startswith('otpauth://totp/')
    assert client.post('/api/v1/setup/finish', json={'session': ses}).status_code == 401   # code TOTP pas encore saisi
    assert client.post('/api/v1/setup/totp', json={'session': ses, 'code': '1'}).json()['key'] == 'auth.totp_faux'
    assert client.post('/api/v1/setup/totp', json={'session': ses, 'code': code(r['totp_secret'])}).status_code == 200
    assert client.post('/api/v1/setup/finish', json={'session': ses}).status_code == 200
    assert client.get('/api/v1/me').json()['totp'] is True
    assert lire_code() == ''
    assert client.post('/api/v1/setup/start', json={'code': c}).status_code == 409


def test_assistant_sans_totp(client, monkeypatch):
    ses, r = assistant(client, lire_code(), 'gestion', MDP)
    assert r.json() == {}
    assert client.post('/api/v1/setup/finish', json={'session': ses}).status_code == 200
    assert compte()['totp_etat'] == 'off' and compte()['utilisateur'] == 'gestion'
    assert client.post('/api/v1/auth/logout').status_code == 200 and client.get('/api/v1/me').status_code == 401
    assert entrer(client, MDP, 'gestion').json()['ok'] is True


def test_un_seul_compte_ni_sso_ni_jeton(client):
    """Profil léger : aucune route OIDC, Active Directory, jetons d'API ou autres comptes, même pour l'administrateur."""
    chemins = {c for c, _ in routes(client.app)}
    interdits = ('oidc', 'callback', '/ad', 'local', 'token', '/api/acces', '/api/moi', '/api/maj', 'setup/access', '/api/v1/config',
                 '/api/v1/logs', '/api/v1/audit', '/api/v1/updates', '/api/v1/system')
    restes = [c for c in chemins if any(x in c for x in interdits)]
    assert not restes, restes
    assert {c for c in chemins if c.startswith('/api/v1/access')} == {'/api/v1/access', '/api/v1/access/sessions/close'}
    poser('admin', MDP)
    entrer(client, MDP)
    for m, u in (('GET', '/auth/oidc'), ('GET', '/auth/callback?code=x&state=y'), ('POST', '/api/v1/auth/reauth/oidc'),
                 ('GET', '/api/v1/access/local'), ('POST', '/api/v1/access/local'), ('PUT', '/api/v1/access/oidc'),
                 ('PUT', '/api/v1/access/ad'), ('POST', '/api/v1/access/ad/test'), ('GET', '/api/v1/access/tokens'),
                 ('POST', '/api/v1/access/tokens'), ('PUT', '/api/v1/setup/access'), ('POST', '/api/acces/jetons'),
                 ('POST', '/api/v1/access/local/admin/approve'), ('POST', '/api/v1/config/export'),
                 ('GET', '/api/v1/config'), ('GET', '/api/v1/audit')):
        assert client.request(m, u, json={}, follow_redirects=False).status_code == 404, (m, u)
    # un jeton au format du socle n'ouvre rien, ni les en-têtes d'une passerelle
    client.cookies.clear()
    for e in ({'Authorization': 'Bearer kigrate_' + 'a' * 43}, {'X-Kigrate-Cle': '', 'Remote-User': 'admin'}):
        assert client.get('/api/v1/plans', headers=e).status_code == 401
    m = client.get('/api/v1/auth/methods').json()
    assert m['oidc'] is False and m['ad'] is False and m['passerelle'] is False


def test_variables_d_environnement_sans_effet_sur_l_acces(monkeypatch):
    vider()
    monkeypatch.setenv('KIGRATE_SANS_CLE', '1')
    monkeypatch.setenv('KIGRATE_CLE_PASSERELLE', 'x' * 40)
    c = ouvrir()
    assert c.get('/api/v1/plans').status_code == 401
    assert c.get('/api/v1/plans', headers={'X-Kigrate-Cle': 'x' * 40, 'Remote-User': 'admin'}).status_code == 401


def test_toute_route_de_l_api_exige_la_session(client):
    """Routes joignables sans session : liste fermée."""
    libres = {'/api/docs', '/api/openapi.json', '/api/v1/about', '/api/v1/auth/login',
              '/api/v1/auth/logout', '/api/v1/auth/methods', '/api/v1/auth/totp', '/api/v1/health', '/api/v1/setup/account', '/api/v1/setup/appbackup',
              '/api/v1/setup/appbackup/test', '/api/v1/setup/finish', '/api/v1/setup/restore/list', '/api/v1/setup/restore/preview',
              '/api/v1/setup/restore/run', '/api/v1/setup/restore/upload', '/api/v1/setup/start', '/api/v1/setup/status',
              '/api/v1/setup/totp'}
    vues = set()
    for c, methodes in routes(client.app):
        if not c.startswith('/api/'):
            continue
        for m in methodes:
            s = client.request(m, re.sub(r'\{[^}]+\}', '1', c), json={}).status_code
            if c in libres:
                vues.add(c)
            else:
                assert s == 401, (m, c, s)
    assert vues == libres
    for c in ('/api/v1/setup/appbackup/test', '/api/v1/setup/restore/list', '/api/v1/setup/restore/run', '/api/v1/setup/restore/preview'):
        assert client.post(c, json={'session': 'inconnue'}).status_code == 400          # session de l'assistant exigée
    assert client.put('/api/v1/setup/appbackup', json={'session': 'inconnue', 'settings': {}}).status_code == 400


def test_a_propos_et_code_source(client):
    poser('admin', MDP)
    entrer(client, MDP)
    ab = client.get('/api/v1/about').json()
    assert ab['nom'] == 'kigrate' and 'AGPL-3.0-or-later' in str(ab) and 'komavil/kigrate' in str(ab)
    r = client.get('/api/v1/about/source')
    assert r.status_code == 200 and r.content[:2] == b'\x1f\x8b'


def test_profil_mot_de_passe_et_totp(client, monkeypatch):
    poser('admin', MDP)
    entrer(client, MDP)
    n = {'password': 'nouveau mot de passe', 'confirmation': 'nouveau mot de passe'}
    r = client.post('/api/v1/me/password', json={'current': 'faux', **n})
    assert r.status_code == 401 and r.json()['key'] == 'compte.mdp_actuel'
    r = client.post('/api/v1/me/password', json={'current': MDP, **n})
    assert r.status_code == 200 and r.json()['key'] == 'compte.mdp_change'
    t = client.post('/api/v1/me/totp/start').json()
    assert client.post('/api/v1/me/totp/enable', json={'code': code(t['totp_secret'])}).status_code == 200
    assert client.get('/api/v1/me').json()['totp'] is True
    assert client.post('/api/v1/me/totp/disable', json={'code': '000000'}).status_code == 401
    oublier_codes()
    assert client.post('/api/v1/me/totp/disable', json={'code': code(t['totp_secret'])}).status_code == 200
    assert client.get('/api/v1/me').json()['totp'] is False


def test_reset_admin_de_la_console(client, capsys):
    poser('admin', MDP, 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP')
    assert entrer(client, MDP, totp=code('JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP')).status_code == 200
    assert client.get('/api/v1/me').status_code == 200
    assert cli.main(['reset-admin']) == 0
    out = capsys.readouterr().out
    c = lire_code()
    assert out.count(c) == 2                                     # français et anglais
    assert compte() is None and client.get('/api/v1/me').status_code == 401          # sessions fermées
    # code affiché à la demande, renouvelable
    assert cli.main(['enroll-code']) == 0 and c in capsys.readouterr().out
    assert cli.main(['enroll-code', '--new']) == 0 and c not in capsys.readouterr().out
