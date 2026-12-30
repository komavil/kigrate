"""Interface : aucun texte français sans traduction anglaise (tools/i18n-check.py)."""
import json
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))


def test_textes_traduits():
    r = subprocess.run([sys.executable, os.path.join(ROOT, 'tools', 'i18n-check.py')], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[-2000:]



def test_journal_des_operations_traduit():
    """Le journal d'une opération est fait de lignes horodatées du serveur : chacune passe par la traduction."""
    d = json.load(open(os.path.join(ROOT, 'server', 'kigrate', 'static', 'i18n', 'en.json'), encoding='utf-8'))
    motif, sortie = d['patterns'][-1]
    assert re.fullmatch(motif, '2026-12-29 10:00:00 Disque lié').groups() == ('2026-12-29 10:00:00', 'Disque lié') and sortie == '{1} {2}'
    app = open(os.path.join(ROOT, 'server', 'kigrate', 'static', 'app.js'), encoding='utf-8').read()
    assert 'log.append(txt.slice(vu))' not in app
