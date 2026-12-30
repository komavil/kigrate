#!/usr/bin/env python3
"""Génère la page Ports de kigrate à partir de tools/docs/ports_data.py : docs/images/ports-*-{fr,en}.svg,
docs/ports.md, docs/ports.en.md, docs/ports.html et server/kigrate/static/ports-data.js (page Ports de l'interface,
affichée par ports-view.js, composant de ksocle servi sous /static/ports-view.js).

Usage : python3 tools/docs/schema-ports.py
"""
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
RACINE = ICI.parents[1]
sys.path.insert(0, str(ICI))
sys.path.insert(0, str(RACINE / 'server'))
import kigrate  # noqa: E402,F401  (place kigrate/_vendor, donc ksocle, dans sys.path)
from ksocle.ports import schema as ports_schema  # noqa: E402
from ports_data import DONNEES  # noqa: E402

UI_JS = RACINE / 'server' / 'kigrate' / 'static' / 'ports-data.js'
UI_CSS = UI_JS.with_name('ports.css')          # feuille à part : politique de sécurité sans style en ligne

if __name__ == '__main__':
    for p in ports_schema.generer(DONNEES, RACINE, ui_js=UI_JS, ui_css=UI_CSS):
        print(p.relative_to(RACINE))
