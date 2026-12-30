# SPDX-License-Identifier: AGPL-3.0-or-later
"""Administration de kigrate pour les essais : base sans compte, compte posé directement, client connecté."""
import os
import shutil
import time

from fastapi.testclient import TestClient
from ksocle.admin.acces import hacher, totp_a, totp_nouveau

from kigrate import administration, app as appmod, config, db

ENTETES = {'X-Requested-With': 'kigrate'}
TABLES = ('socle_comptes', 'socle_reglages', 'socle_audit', 'socle_jetons', 'socle_problemes', 'socle_revisions')


def vider():
    """Machine jamais enrôlée : ni compte, ni réglage d'administration, d'aucune version."""
    administration.fermer()
    db.init()
    for t in TABLES:
        db.x(f'DROP TABLE IF EXISTS {t}')
    db.x("DELETE FROM setting WHERE k LIKE 'securite%'")
    shutil.rmtree(os.path.join(config.VAR, 'secrets'), ignore_errors=True)
    shutil.rmtree(os.path.join(config.VAR, 'securite'), ignore_errors=True)


def client() -> TestClient:
    """Service démarré sur la base en place."""
    c = TestClient(appmod.creer(), base_url='https://testserver', headers=ENTETES)
    c.socle = c.app.state.socle
    return c


def autre(c) -> TestClient:
    """Autre navigateur sur le même service."""
    return TestClient(c.app, base_url='https://testserver', headers=ENTETES)


def routes(app):
    """(chemin, méthodes) de toutes les routes, celles des routeurs inclus comprises."""
    for r in getattr(app, 'routes', app):
        inclus = getattr(r, 'original_router', None)
        if inclus is not None:
            yield from routes(inclus)
        elif getattr(r, 'path', None) is not None:
            yield r.path, sorted(getattr(r, 'methods', None) or ())


def poser(utilisateur, mdp, totp_secret=None, etat=None, origine='web'):
    """Compte administrateur posé sans passer par l'assistant ; remplace l'existant."""
    s = administration.en_service()
    s.stock.transaction([('DELETE FROM socle_comptes', ()), (
        'INSERT INTO socle_comptes (utilisateur, hash, role, totp_secret, totp_etat, cree, origine) VALUES (?,?,?,?,?,?,?)',
        (utilisateur, hacher(mdp), 'admin', totp_secret, etat or ('on' if totp_secret else 'off'), time.time(), origine))])
    s.acces.effacer_secret('enroll-code')
    return s


def compte():
    return administration.en_service().compte()


def code(secret, decalage=0):
    return totp_a(secret, int(time.time()) + decalage)


def oublier_codes():
    administration.en_service().acces._codes_utilises.clear()


def entrer(c, mdp, nom='admin', totp=''):
    return c.post('/api/v1/auth/login', json={'username': nom, 'password': mdp, 'totp': totp})


def assistant(c, code_, nom='admin-exemple', mdp='motdepasse-exemple-12', totp=False):
    """Assistant de premier démarrage jusqu'au compte ; rend (session, réponse de l'étape du compte)."""
    r = c.post('/api/v1/setup/start', json={'code': code_})
    if r.status_code != 200:
        return None, r
    s = r.json()['session']
    return s, c.post('/api/v1/setup/account', json={'session': s, 'username': nom, 'password': mdp, 'confirmation': mdp, 'totp': totp})


__all__ = ['ENTETES', 'assistant', 'autre', 'client', 'code', 'compte', 'entrer', 'oublier_codes', 'poser', 'routes', 'totp_nouveau', 'vider']
