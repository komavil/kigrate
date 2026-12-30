#!/usr/bin/env python3
"""Construit server/kigrate/static/i18n/en.json (dictionnaire français → anglais de l'interface) à partir de
tools/i18n/en.tsv (textes de l'interface, une ligne par texte : français, tabulation, anglais) et de
tools/i18n/en-server.tsv (messages du serveur, « {} » pour une valeur variable).
Les pages communes de ksocle ont leurs propres textes. Contrôle de couverture : tools/i18n-check.py."""
import json
import os
import re
import sys

R = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV = os.path.join(R, 'tools', 'i18n', 'en.tsv')
SERVEUR = os.path.join(R, 'tools', 'i18n', 'en-server.tsv')
OUT = os.path.join(R, 'server', 'kigrate', 'static', 'i18n', 'en.json')
SPECIAUX = set('\\^$.|?*+()[]{}/')


def motif(fr: str) -> str:
    """Gabarit « texte {} texte » → expression régulière JavaScript et Python (groupes non gourmands)."""
    parts = [''.join('\\' + c if c in SPECIAUX else c for c in part) for part in fr.split('{}')]
    g = '([\\s\\S]*?)'   # valeur variable : éventuellement vide, sur plusieurs lignes (journal)
    src = g.join(parts)
    # valeur finale vide : le texte affiché est rogné (« test en échec : » sans rien après)
    if fr.endswith(' {}') and len(parts) > 1:
        src = g.join(parts[:-2] + [parts[-2][:-1] + '(?: ' + g + ')?' + parts[-1]]) if parts[-2].endswith(' ') else src
    return src


def sortie(en: str) -> str:
    k = iter(range(1, 100))
    return re.sub(r'\{\}', lambda _: '{%d}' % next(k), en)


def lire(chemin):
    for n, line in enumerate(open(chemin, encoding='utf-8'), 1):
        line = line.rstrip('\n')
        if not line:
            continue
        fr, sep, en = line.partition('\t')
        if not sep:
            sys.exit(f'{chemin}:{n} : tabulation absente')
        yield fr.strip(), (en if en.startswith(' ') else en.strip())


# motifs : phrases construites (pluriels « 3 points » etc. sont gérés par K.plural)
MOTIFS = [
    # étapes des rapports construites par le moteur (noms variables)
    [r'contrôle (\S+) (\S+)', 'check {1} {2}'],
    [r'script (pre|post)', '{1} script'],
    [r"script (pre|post) dans l'invité", '{1} script in the guest'],
    [r'fichier trop gros \((\d+) Mio au plus\)', 'file too large ({1} MiB at most)'],
    # sauvegarde de l'application (messages du module commun appbackup et du serveur)
    ['Restauration impossible pendant des opérations en cours : (.+)\\.', 'Restore not possible while operations are running: {1}.'],
    ["Contrôle\\ d'intégrité\\ en\\ échec\\ :\\ (.+)\\.", 'Integrity check failed: {1}.'],
    ['Cette\\ sauvegarde\\ vient\\ de\\ (.+?),\\ pas\\ de\\ (.+)\\.', 'This backup comes from {1}, not {2}.'],
    ["Sauvegarde\\ de\\ la\\ version\\ (.+?),\\ plus\\ récente\\ que\\ la\\ version\\ installée\\ (.+)\\ :\\ mettre\\ l'appliance\\ à\\ jour\\ d'abord\\.", 'Backup made by version {1}, newer than the installed version {2}: update the appliance first.'],
    ['Phrase\\ de\\ passe\\ trop\\ courte\\ \\((.+)\\ caractères\\ au\\ moins\\)\\.', 'Passphrase too short (at least {1} characters).'],
    ['Valeur\\ invalide\\ :\\ (.+)\\.', 'Invalid value: {1}.'],
    ['Destination\\ injoignable\\ ou\\ refusée\\ :\\ (.+)', 'Destination unreachable or refused: {1}'],
    ['(\\S+)\\ injoignable\\ :\\ (.+)', '{1} unreachable: {2}'],
    ["Outil\\ absent\\ de\\ l'appliance\\ :\\ (.+)\\.", 'Tool missing on the appliance: {1}.'],
]


def construire() -> dict:
    exact, gabarits = dict(lire(TSV)), []
    # un texte de en.tsv ou un motif ci-dessus garde sa traduction
    for fr, en in lire(SERVEUR):
        if '{}' not in fr:
            exact.setdefault(fr, en)
        elif fr.replace('{}', '').strip(' :;') and fr not in (g for g, _ in gabarits):
            gabarits.append((fr, [motif(fr), sortie(en)]))
    # les plus précis d'abord (plus de texte fixe) ; en dernier, une ligne du journal : « AAAA-MM-JJ HH:MM:SS message »
    gabarits.sort(key=lambda g: -len(g[0].replace('{}', '')))
    return {'exact': exact, 'patterns': [*MOTIFS, *(m for _, m in gabarits), [r'(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (.+)', '{1} {2}']]}


if __name__ == '__main__':
    dico = construire()
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, 'w', encoding='utf-8') as f:
        json.dump(dico, f, ensure_ascii=False, indent=0, sort_keys=True)
        f.write('\n')
    print(f'{OUT} : {len(dico["exact"])} textes, {len(dico["patterns"])} motifs')
