"""Page Ports de l'interface kigrate : composant commun (ksocle, écran `ecranPortsSocle` de la coquille) alimenté par static/ports-data.js,
à jour avec tools/docs/ports_data.py ; scripts chargés par index.html ; plus de tableau en dur ni de commandes de
pare-feu ; mention des marques dans À propos.

Lancer : python3 -m pytest tools/docs
"""
import json
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
RACINE = ICI.parents[1]
STATIC = RACINE / 'server' / 'kigrate' / 'static'
sys.path.insert(0, str(ICI))
sys.path.insert(0, str(RACINE / 'server'))
import kigrate  # noqa: E402,F401  (ksocle figé dans kigrate/_vendor)
from ksocle.ports import schema as ps  # noqa: E402
from ports_data import DONNEES  # noqa: E402


def test_donnees_ui_a_jour():
    attendu = ('// Généré par tools/docs/schema-ports.py — ne pas éditer.\nwindow.PORTS_DATA = '
               + json.dumps(ps.module_ui(DONNEES, css_externe=True), ensure_ascii=False) + ';\n')
    assert (STATIC / 'ports-data.js').read_text(encoding='utf-8') == attendu, \
        'ports-data.js périmé : relancer python3 tools/docs/schema-ports.py'


def test_page_branchee_sur_le_composant():
    idx = (STATIC / 'index.html').read_text(encoding='utf-8')
    i = [idx.index(f'/static/{f}') for f in ('ports-view.js', 'ports-data.js', 'app.js')]
    assert i == sorted(i), 'ordre de chargement : ports-view.js, ports-data.js, app.js'
    app = (STATIC / 'app.js').read_text(encoding='utf-8')
    assert 'ecranPortsSocle(page, ctx)' in app and 'FLOWS' not in app, 'écran commun, aucun tableau en dur'
    commun = (Path(kigrate.__file__).parent / '_vendor/ksocle/web/socle/coquille.js').read_text(encoding='utf-8')
    corps = commun[commun.index('function ecranPortsSocle('):][:1200]
    assert 'PortsView.render(' in corps and 'window.PORTS_DATA' in corps and 'LANGUE' in corps and 'data-theme' in corps


def test_feuille_a_jour_sans_style_en_ligne():
    css = (STATIC / 'ports.css').read_text(encoding='utf-8')
    assert css.startswith('/* Généré par tools/docs/schema-ports.py') and '.psv' in css
    assert '/static/ports.css' in (STATIC / 'index.html').read_text(encoding='utf-8')


def test_aucun_flux_hyperv():
    texte = json.dumps(DONNEES, ensure_ascii=False).lower()
    for dep in DONNEES['deployments']:
        assert 'hyper-v' not in json.dumps(dep, ensure_ascii=False).lower()
    assert all('hyper-v' not in json.dumps(f, ensure_ascii=False).lower() for f in DONNEES['flows'])
    assert 'hyper-v' in texte   # seule la note qui le dit


def test_ecoute_443_seulement():
    """Flux entrants vers l'appliance : 443/TCP, et 22/TCP facultatif le temps d'un accès système."""
    entrants = [f for f in DONNEES['flows'] if f['dst'] == {'fr': 'Appliance kigrate', 'en': 'kigrate appliance'}]
    assert [(f['port'], f['proto'], f['required']) for f in entrants] == [('443', 'TCP', True), ('22', 'TCP', False)]


def test_marques_dans_a_propos():
    app = (STATIC / 'app.js').read_text(encoding='utf-8')
    assert 'Les noms et logos cités sont des marques de leurs propriétaires respectifs ; logos Simple Icons, CC0.' in app
