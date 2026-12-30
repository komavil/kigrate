#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Relève les messages que le serveur kigrate envoie à l'interface : détail des erreurs HTTP, exceptions, lignes du journal
d'une opération, valeurs texte des réponses et des rapports. Les valeurs variables (f-string, concaténation) sont notées
{} ; tools/i18n-check.py vérifie que chaque message est traduit par tools/i18n/en-server.tsv ou en.tsv.

Usage : python3 tools/i18n/server_strings.py   (un message par ligne, avec fichier:ligne)"""
from __future__ import annotations

import ast
import re
from pathlib import Path

SERVEUR = Path(__file__).resolve().parents[2] / 'server' / 'kigrate'
APPELS = re.compile(r'^(HTTPException|\w+Error|\w+Exception|Erreur\w*|log|wait|alerte?|journal)$')
# messages de la console, pas de l'interface ; node_agent.py tourne sur le nœud Proxmox VE
EXCLUS = {'cli.py', 'node_agent.py'}


def gabarit(n: ast.AST) -> str | None:
    """Texte d'un littéral, d'une f-string ou d'une concaténation ; valeurs variables → {}."""
    if isinstance(n, ast.Constant) and isinstance(n.value, str):
        return n.value
    if isinstance(n, ast.JoinedStr):
        return ''.join(v.value if isinstance(v, ast.Constant) else '{}' for v in n.values)
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
        a, b = gabarit(n.left), gabarit(n.right)
        if a is not None or b is not None:
            return ('{}' if a is None else a) + ('{}' if b is None else b)
    return None


def feuilles(n: ast.AST) -> list[str]:
    """Textes possibles d'une valeur : « a if c else b », « a or b »."""
    if isinstance(n, ast.IfExp):
        return feuilles(n.body) + feuilles(n.orelse)
    if isinstance(n, ast.BoolOp):
        return [t for v in n.values for t in feuilles(v)]
    g = gabarit(n)
    return [g] if g else []


def releve() -> dict[str, list[str]]:
    vus: dict[str, list[str]] = {}
    for f in sorted(SERVEUR.glob('*.py')):
        if f.name in EXCLUS:
            continue
        for n in ast.walk(ast.parse(f.read_text(encoding='utf-8'))):
            if isinstance(n, ast.Call) and APPELS.match(getattr(n.func, 'attr', getattr(n.func, 'id', ''))):
                args = [*n.args, *(k.value for k in n.keywords if k.arg in ('detail', 'msg', 'message'))]
                args += [b for a in args for v in ast.walk(a) if isinstance(v, ast.FormattedValue) and isinstance(v.value, ast.IfExp)
                         for b in (v.value.body, v.value.orelse)]
            elif isinstance(n, ast.Dict):
                args = n.values
            else:
                continue
            for a in args:
                for g in feuilles(a):
                    if '\n' not in g and re.search(r'[A-Za-zÀ-ÿ]{2}', g.replace('{}', '')):
                        vus.setdefault(g.strip(), []).append(f'{f.name}:{a.lineno}')
    return vus


if __name__ == '__main__':
    for g, ou in sorted(releve().items()):
        print(f'{g}\t{ou[0]}')
