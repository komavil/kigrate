# SPDX-License-Identifier: AGPL-3.0-or-later
"""Contrôle du texte réellement affiché, appelé par les outils de captures : aucune valeur vide écrite en toutes lettres
(« null », « undefined »…) et, dans un écran anglais, aucun texte de l'appli resté en français."""
import json
import os

from traduction import Dictionnaire

RACINE = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
VIDES = {'null', 'undefined', 'false', 'true', 'NaN', '[object Object]'}
TEXTES = """() => { const r = [], w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (w.nextNode()) { const e = w.currentNode.parentElement, x = w.currentNode.textContent.trim();
    if (x && !e.closest('script, style') && e.checkVisibility()) r.push(x); }
  return r; }"""
_dico = None


def defauts(page, langue: str, saisies=()) -> list[str]:
    """`saisies` : textes des données de démonstration, écrits par l'utilisateur, donc jamais traduits."""
    global _dico
    if _dico is None:
        with open(os.path.join(RACINE, 'server', 'kigrate', 'static', 'i18n', 'en.json'), encoding='utf-8') as f:
            d = json.load(f)
        _dico = Dictionnaire(d['exact'], d['patterns'])
    r = []
    for t in dict.fromkeys(page.evaluate(TEXTES)):
        if t in VIDES:
            r.append(f'valeur vide affichée : {t}')
        elif langue == 'en' and _dico.phrase_francaise(t) and not any(s in t for s in saisies):
            r.append(f'resté en français : {t[:160]}')
    return r
