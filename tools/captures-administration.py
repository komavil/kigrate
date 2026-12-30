#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Parcours et captures de l'interface (écrans de kigrate et écrans communs de ksocle) dans un navigateur sans affichage,
sur une instance locale et des données inventées (tools/demo_locale.py) : français et anglais, sombre et clair, 1440 et
390 px. Contrôles : aucune erreur JavaScript, aucun 404 ni 5xx, aucun débordement, aucun texte manquant, textes de 12 px au
moins, contraste de 4,5 au moins, menu limité au profil léger ; puis l'assistant de premier démarrage de bout en bout,
l'assistant de configuration, Mon compte, la session perdue et la première proposition de sauvegarde.

Usage : python3 tools/captures-administration.py [sortie]     (Python avec playwright, fastapi, uvicorn, PyJWT)
Sortie par défaut : ~/captures/kigrate/admin-ksocle. Code de sortie 1 si un contrôle échoue. Chaque image est à relire à l'œil."""
import hashlib
import os
import shutil
import sys

from playwright.sync_api import sync_playwright

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import demo_locale as demo  # noqa: E402
from demo_locale import MDP, Instance, Nav, verifie  # noqa: E402

OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser('~/captures/kigrate/admin-ksocle')
MENU = ['assistant', 'plans', 'reports', 'platforms', 'ports', 'access', 'setup', 'security', 'appbackup', 'alerts']
ECRANS = MENU + ['migration?id=m0', 'about']


def ecrans(nav):
    p = nav.p
    vus = p.eval_on_selector_all('.sidenav .nav-item', 'l => l.map(a => a.dataset.route)')
    verifie(sorted(vus) == sorted(MENU), f'{nav.n} : entrées du menu {vus}')
    for e in ECRANS:
        nav.ouvrir(e)
        nav.image(e.split('?')[0])
        if e == 'access':
            onglets = p.locator('#main [role="tab"]')
            for o in range(1, onglets.count()):
                onglets.nth(o).click()
                p.wait_for_load_state('networkidle')
                nav.image(f'access-onglet-{o + 1}')
    nav.ouvrir('plans?sel=p:p1')
    p.wait_for_selector('.kg-detail')
    nav.image('plans-detail')
    nav.ouvrir('setup')
    etapes = p.locator('.wiz-etape-btn')
    for i in range(etapes.count()):
        etapes.nth(i).click()
        p.wait_for_load_state('networkidle')
        p.wait_for_selector('#main .loading, #main .chargement', state='detached')
        verifie(not p.locator('#main .erreur-carte').count(), f'{nav.n} : étape {i + 1} de l\'assistant de configuration en erreur')
        nav.image(f'setup-etape-{i + 1}')
    if p.viewport_size['width'] < 600:
        p.click('#nav-toggle')
        nav.image('menu', False)
        p.locator('#nav-scrim').click(position={'x': 380, 'y': 500})
    p.locator('.ks-aide-btn').click()
    nav.image('menu-aide', False)
    p.keyboard.press('Escape')
    p.click('#tb-user')
    nav.image('menu-utilisateur', False)
    p.click('#menu-user [data-act="compte"]')
    p.wait_for_selector('.dlg #mc-totp button')
    nav.image('mon-compte', False)
    p.click('.dlg .btn-fermer')
    nav.ouvrir('appbackup')
    p.locator('.kg .btn-danger').first.click()
    p.wait_for_selector('.modal')
    nav.image('restaurer', False)
    p.keyboard.press('Escape')
    gestes_confirmes(nav)
    # session perdue : écran de connexion, rien de la page derrière, retour à la même adresse
    nav.ctx.clear_cookies()
    p.evaluate("location.hash = '#/platforms'")
    p.wait_for_selector('#f-cnx')
    verifie('vcenter-paris' not in p.inner_text('body') and not p.locator('.modal').count(), f'{nav.n} : page lisible derrière la connexion')


def gestes_confirmes(nav):
    """Identité redemandée : phrase de passe de la sauvegarde, envoi des outils invités (fichier d'essai)."""
    p = nav.p

    def confirmer(nom, chemin):
        p.wait_for_selector('#ra-v')
        nav.image(nom, False)
        p.fill('#ra-v', demo.MDP)
        with p.expect_response(lambda r: chemin in r.url and r.status == 200):
            p.locator('.dlg button[type="submit"]').click()
        p.wait_for_selector('#ra-v', state='detached')
        p.wait_for_load_state('networkidle')
    nav.ouvrir('appbackup')
    phrases = p.locator('.kg input[autocomplete="new-password"]:not([disabled])')
    for i in (phrases.count() - 2, phrases.count() - 1):
        phrases.nth(i).fill('phrase de passe de demonstration')
    p.locator('.kg .btn-primary:has(use[href$="#i-save"])').click()
    confirmer('confirmation-sauvegarde', '/api/v1/appbackup/settings')
    nav.ouvrir('platforms')
    contenu = b'MZ' + nav.n.encode() + b'\0' * 1_500_000
    sha = hashlib.sha256(contenu).hexdigest()
    p.set_input_files('input[type="file"]', {'name': 'virtio-win-guest-tools.exe', 'mimeType': 'application/octet-stream', 'buffer': contenu})
    p.get_by_text(sha).wait_for()
    nav.image('outils-invites-empreinte')
    p.locator('.kg .btn-primary:has(use[href$="#i-upload"])').click()
    confirmer('confirmation-outils', '/api/v1/tools/virtio?')
    p.get_by_text(sha).first.wait_for()
    nav.ouvrir('plans')


def premier_acces(b, url):
    """Première session d'une appliance dont le compte vient du déploiement : restaurer ou planifier."""
    nav = Nav(b, url, OUT, 'fr', 'sombre')
    nav.connexion(False)
    nav.p.wait_for_selector('.modal')
    nav.image('premiere-session', False)
    nav.p.get_by_role('button', name='Plus tard').click()
    nav.p.wait_for_selector('.modal', state='detached')
    nav.p.reload()
    nav.p.wait_for_selector('#main .page h1')
    nav.p.wait_for_load_state('networkidle')
    verifie(not nav.p.locator('.modal').count(), 'première session : proposition affichée une seconde fois')
    nav.ctx.close()


def assistant(b, langue, theme, large, port):
    i = Instance(port, enrolee=False)
    socle = demo.administration.en_service()
    nav = Nav(b, i.url, OUT, langue, theme, large)
    p = nav.p
    p.goto(nav.url + '/')
    p.wait_for_selector('#w-code')
    nav.image('assistant-1-code')
    p.fill('#w-code', socle.acces.code_enrolement())
    p.click('#w-f button[type="submit"]')
    p.wait_for_selector('#w-u')
    nav.image('assistant-2-compte')
    p.click('#w-restau')
    p.wait_for_selector('#w-propre .radios')
    nav.image('assistant-restaurer')
    p.locator('#w-propre input[value="destination"]').check()
    nav.image('assistant-restaurer-partage')
    p.locator('#w-propre .btn-row .btn').filter(has_text='installation').click()
    p.wait_for_selector('#w-u')
    p.fill('#w-u', 'ops-admin')
    p.fill('#w-p', MDP)
    p.fill('#w-p2', MDP)
    p.set_checked('#w-totp', langue == 'fr')
    p.click('#w-f button[type="submit"]')
    if langue == 'fr':
        p.wait_for_selector('[data-secret]')
        secret = p.inner_text('[data-secret]').replace(' ', '')
        nav.p.add_style_tag(content='.qr, [data-secret] { filter: blur(6px); }')
        nav.image('assistant-3-totp')
        p.locator('.wiz-main input[autocomplete="one-time-code"]').fill(demo.adm.code(secret))
        p.locator('.wiz-main button[type="submit"]').click()
    p.wait_for_selector('#w-propre input[type="time"], .wiz-main input[type="time"]')
    nav.image('assistant-4-sauvegarde')
    p.locator('.wiz-main .btn-ghost').last.click()
    p.wait_for_selector('.wiz-main input[type="time"]', state='detached')
    p.wait_for_load_state('networkidle')
    nav.image('assistant-5-fin')
    p.locator('.wiz-main .btn-primary').last.click()
    p.wait_for_selector('#main .page h1')
    c = demo.adm.compte()
    verifie(c['utilisateur'] == 'ops-admin' and c['totp_etat'] == ('on' if langue == 'fr' else 'off'), 'assistant : compte non enregistré')
    nav.ctx.close()
    i.fermer()


def main():
    os.makedirs(OUT, exist_ok=True)
    temoin = os.path.join(OUT, '.captures-kigrate')              # seules les images d'un passage précédent sont effacées
    if os.path.exists(temoin):
        for f in open(temoin, encoding='utf-8').read().split():
            if os.path.basename(f) == f and os.path.exists(os.path.join(OUT, f)):
                os.remove(os.path.join(OUT, f))
    try:
        with sync_playwright() as pw:
            b = demo.chromium(pw)
            i = Instance(19151)
            for langue, theme, large in (('fr', 'sombre', 1440), ('en', 'clair', 1440), ('fr', 'clair', 390), ('en', 'sombre', 390)):
                nav = Nav(b, i.url, OUT, langue, theme, large)
                nav.connexion()
                ecrans(nav)
                nav.ctx.close()
            i.fermer()
            i = Instance(19152, premier=True)
            premier_acces(b, i.url)
            i.fermer()
            for n, x in enumerate((('fr', 'sombre', 1440), ('en', 'clair', 1440), ('en', 'clair', 390))):
                assistant(b, *x, 19153 + n)
            b.close()
    finally:
        shutil.rmtree(demo.DOSSIER, ignore_errors=True)
    with open(temoin, 'w', encoding='utf-8') as fd:
        fd.write('\n'.join(sorted(demo.images)))
    print(f'{len(demo.images)} captures dans {OUT} ; {len(demo.echecs)} écart(s)')
    return 1 if demo.echecs else 0


if __name__ == '__main__':
    code = main()
    sys.stdout.flush()
    os._exit(code)
