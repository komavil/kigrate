#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Captures de la page Administration › Système immuable dans l'interface de kigrate, sans appliance. La page est commune
(ksocle, essayée chez elle) ; ici : sa place dans le menu, son rendu avec les feuilles de style de kigrate, le retrait de l'entrée hors
appliance. Instance locale (tools/demo_locale.py) ; les réponses de /api/v1/immuable* sont inventées et passent par la vraie
traduction du moteur root. Français et anglais, thème clair et sombre, ordinateur et téléphone.

Usage : python3 tools/captures-immuable.py [sortie] [port=19141]     (Python avec playwright, fastapi et uvicorn)
Sortie par défaut : docs/captures/immuable. Code de sortie 1 si un contrôle échoue. Chaque image est à relire à l'œil."""
import json
import os
import sys
import time

from playwright.sync_api import sync_playwright

import demo_locale as demo
from demo_locale import RACINE, verifie

sys.path.insert(0, os.path.join(RACINE, 'appliance'))
import kigrate_socle  # noqa: E402,F401  (déclaration de l'appliance)
from ksocle.appliance import moteur as m  # noqa: E402

m.SOCLE_PY = os.path.join(RACINE, 'appliance', 'socle-immuable', 'bin', 'socle.py')
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(RACINE, 'docs', 'captures', 'immuable')
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 19141
T = int(time.time())
UUID = '5f0c3a9e-7b12-4d6e-9a41-2c8e6d1f0b37'


def etat(refuse=False):
    e = {'actif': True, 'hostname': 'kigrate-01', 'version': '0.0.3', 'essai': False, 'secours': False, 'propres': [],
         'emplacements': [{'partition': '/dev/sda2', 'version': '0.0.3', 'en_service': True}, {'partition': '/dev/sda3', 'vide': True}],
         'integrite': {'ok': True, 'ts': T - 1500}, 'alertes': {}, 'conf': {'partition': '/dev/sda5', 'taille': 480 << 20, 'libre': 455 << 20},
         'donnees': {'partition': '/dev/sdb1', 'taille': 32 << 30, 'libre': 27 << 30, 'lie': UUID, 'jeton': True, 'refuse': None, 'candidats': 1},
         'config': {'n': 3, 'refusees': [], 'cle_absente': False, 'indisponible': False, 'echec_enregistrement': None}}
    if refuse:
        e['donnees'] = {'partition': None, 'lie': UUID, 'jeton': True, 'refuse': '/dev/sdc1', 'candidats': 0}
        e['config'].update(n=None, refusees=[3, 2, 1], indisponible=True)
    return e


VERSIONS = [{'n': n, 'valide': True, 'raison': None, 'courante': n == 3, 'ts': T - age, 'auteur': a, 'motif': mo} for n, a, mo, age in (
    (3, 'kigrate-admin', 'modifiée depuis l\'interface', 7200), (2, 'console', 'console : IPv4', 3 * 86400),
    (1, 'kigrate', 'premier démarrage', 9 * 86400))]
VOIE = {'attente': {'couche': 'appli', 'nom': 'kigrate', 'de': '0.0.1-alpha', 'version': '0.0.2-alpha', 'paire': '0.0.3:0.0.2-alpha'},
        'permises': ['services', 'soft-reboot', 'kexec', 'complet'], 'occupe': ['réplication d\'une VM en cours'], 'bloques': [], 'pause': False,
        'reglages': {'services': True, 'soft_reboot': True, 'kexec': True}, 'a_prouver': None, 'kexec_materiel': None, 'suivi': None,
        'historique': []}
ACTIONS = {'': 'etat', '/config': 'config_liste', '/maj': 'maj_statut', '/voie': 'voie_etat'}


def simuler(page, e, langue):
    def repondre(route):
        chemin = route.request.url.split('/api/v1/immuable', 1)[1].split('?')[0]
        corps = {'': e, '/config': VERSIONS, '/maj': {'etat': 'inactive', 'envoyes': []}, '/voie': VOIE}.get(chemin, [])
        if chemin in ACTIONS:
            corps = m.traduire({'ok': True, 'result': corps}, ACTIONS[chemin], langue)['result']
        if chemin == '/config':
            corps = {'versions': corps, 'courante': {'n': e['config']['n'], 'config': {'syslog': 'journal.exemple.lan:514', 'langue': langue}}}
        route.fulfill(status=200, content_type='application/json', body=json.dumps(corps))
    page.unroute_all()
    page.route('**/api/v1/immuable**', repondre)


def parcours(nav, langue):
    p = nav.p
    nav.connexion(capture=False)
    verifie(not p.locator('.nav-item[data-route="immuable"]').count(), f'{nav.n} : entrée de menu affichée hors appliance')
    for nom, e in (('systeme-immuable', etat()), ('systeme-immuable-refuse', etat(refuse=True))):
        simuler(p, e, langue)
        nav.ouvrir('immuable')
        p.reload()
        p.wait_for_selector('#im-zone .mv [data-mv]')
        p.wait_for_load_state('networkidle')
        verifie(p.locator('.nav-item[data-route="immuable"]').count() == 1, f'{nav.n} : entrée de menu absente')
        nav.image(nom)
    nav.ctx.close()


def main():
    os.makedirs(OUT, exist_ok=True)
    srv = demo.Instance(PORT)
    try:
        with sync_playwright() as pw:
            b = demo.chromium(pw)
            for langue, theme, large in (('fr', 'sombre', 1440), ('fr', 'clair', 1440), ('en', 'sombre', 1440), ('en', 'clair', 1440),
                                         ('fr', 'clair', 390)):
                parcours(demo.Nav(b, srv.url, OUT, langue, theme, large), langue)
            b.close()
    finally:
        srv.fermer()
    print(f'{len(demo.images)} image(s) dans {OUT} ; {len(demo.echecs)} écart(s)')
    return 1 if demo.echecs else 0


if __name__ == '__main__':
    code = main()
    sys.stdout.flush()
    os._exit(code)
