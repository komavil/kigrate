# SPDX-License-Identifier: AGPL-3.0-or-later
"""Coquille d'interface et menu d'aide du logo (ksocle, web/socle) : fichiers de la copie figée servis tels quels, chargés
avant app.js ; menu d'aide monté par le composant commun une fois la barre du haut dessinée ; page sans style ni script en
ligne, chaque fichier cité existe."""
import os
import re

import ksocle

from outils_admin import client as ouvrir

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
STATIC = os.path.join(ROOT, 'server', 'kigrate', 'static')


def _lire(*p):
    return open(os.path.join(*p), encoding='utf-8').read()


def test_composant_servi_depuis_la_copie_figee():
    assert ksocle.__version__ == '0.6.0'
    c = ouvrir()
    for nom, type_ in (('aide.js', 'javascript'), ('aide.css', 'text/css'), ('coquille.js', 'javascript'), ('coquille.css', 'text/css'),
                       ('socle.js', 'javascript'), ('socle.css', 'text/css')):
        r = c.get('/static/socle/' + nom)
        assert r.status_code == 200 and type_ in r.headers['content-type']
        assert r.content == open(os.path.join(ksocle.chemin_web(), 'socle', nom), 'rb').read()
    assert not os.path.exists(os.path.join(STATIC, 'socle')), 'aucune copie à la main du composant'


def test_page_charge_le_composant_avant_app_js():
    html = _lire(STATIC, 'index.html')
    scripts = re.findall(r'<script src="([^"]+)"', html)
    assert '/static/socle/aide.js' in scripts
    assert scripts.index('/static/socle/aide.js') < scripts.index('/static/app.js')
    styles = re.findall(r'<link rel="stylesheet" href="([^"]+)"', html)
    assert styles.index('/static/socle/aide.css') < styles.index('/static/kigrate.css')   # correspondances de kigrate après


def test_monte_une_fois_la_barre_dessinee():
    """demarrerAide (ksocle) monte le menu sur le logo, dans la langue de l'interface : après coquille(), qui crée la barre."""
    js = _lire(STATIC, 'app.js')
    assert 0 < js.index('  coquille({') < js.index('  demarrerAide();')
    assert re.search(r"window\.SOCLE = \{\s*appli: 'kigrate'", js) and "nom: 'kigrate'" in js
    socle = _lire(ksocle.chemin_web(), 'socle', 'socle.js')
    corps = socle[socle.index('function socleAide('):socle.index('function demarrerAide()')]
    assert 'KAide.monter(' in corps and 'LANGUE' in corps
    assert 'KAide.monter' not in js, 'un seul montage, celui du composant commun'


def test_themes_portes_par_les_feuilles_communes():
    """Clair et sombre : data-theme="clair" | "sombre", mêmes noms dans ksocle et dans kigrate."""
    assert ':root[data-theme="clair"]' in _lire(STATIC, 'kigrate.css')
    assert 'data-theme="light"' not in _lire(STATIC, 'kigrate.css')
    assert '[data-theme="clair"]' in _lire(ksocle.chemin_web(), 'socle', 'aide.css') + _lire(ksocle.chemin_web(), 'charte', 'charte.css')


def test_page_sans_contenu_en_ligne_et_fichiers_servis():
    html = _lire(STATIC, 'index.html')
    assert not re.search(r'<style|\sstyle=|\son\w+=|<script(?![^>]*\ssrc=)', html), 'refusé par la politique de sécurité'
    c = ouvrir()
    cites = re.findall(r'(?:src|href)="(/static/[^"]+)"', html)
    assert len(cites) > 20
    for u in cites:
        assert c.get(u).status_code == 200, u


def test_menu_du_profil_leger():
    """Un compte, sans SSO : aucune entrée ni aucun texte de kigrate vers OIDC, annuaire, jetons ou comptes."""
    js = ''.join(_lire(STATIC, *f) for f in [('app.js',)] + [('pages', n) for n in sorted(os.listdir(os.path.join(STATIC, 'pages')))])
    for mot in ('OIDC', 'LDAP', 'access/local', 'access/tokens', 'access/oidc', 'access/ad'):
        assert mot not in js, mot
    assert "cle('cnx.feat_acces', 'Double authentification (TOTP)')" in js
