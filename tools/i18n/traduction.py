# SPDX-License-Identifier: AGPL-3.0-or-later
"""Traduction telle que l'interface la fait (K.t de app.js : entrée exacte, sinon premier motif dont les groupes sont
traduits à leur tour), pour contrôler le résultat et pas seulement la présence d'un motif : un motif général
(« {} sur {} : {} ») prend n'importe quelle phrase et laisse le reste en français."""
import re

ACCENTS = re.compile(r'[àâçéèêëîïôûùœÀÂÇÉÈÊÎÔ«»]')
CODE = re.compile(r'^[\w.\-:/#?=&%+*@!$\[\]{}()<>,;|^~\\]*$')      # sans espace : route, classe, clé, adresse


def mots(s: str) -> set:
    return set(re.findall(r'[a-zà-ÿœ]{2,}', re.sub(r'\{\w*\}', ' ', s.lower())))


class Dictionnaire:
    def __init__(self, exact: dict, motifs: list):
        self.exact = exact
        self.motifs = [(re.compile(p), o) for p, o in motifs]
        # vocabulaire français de l'appli : mots des textes sources qu'aucune traduction n'emploie
        sources = [*exact, *(re.sub(r'\\(.)', r'\1', p.replace('([\\s\\S]*?)', ' ')) for p, _ in motifs)]
        self.vocabulaire = set().union(*map(mots, sources)) - set().union(*map(mots, [*exact.values(), *(o for _, o in motifs)]))

    def francais(self, s: str) -> bool:
        return bool(ACCENTS.search(s) or mots(s) & self.vocabulaire)

    def phrase_francaise(self, s: str) -> bool:
        """Texte affichable (pas une route, une classe ou une clé) qui emploie un mot français de l'appli."""
        return not CODE.match(s.strip()) and self.francais(s)

    def traduire(self, s: str, restes: list, prof: int = 0):
        """Texte anglais, ou None si rien ne le traduit ; `restes` reçoit les valeurs reprises telles quelles."""
        if s in self.exact:
            return self.exact[s]
        if prof > 3 or not re.search(r'[A-Za-zÀ-ÿ]', s):
            return None
        for r, sortie in self.motifs:
            m = r.fullmatch(s)
            if not m:
                continue

            def valeur(x):
                v = m.group(int(x[1])) or ''
                t = self.traduire(v.strip(), restes, prof + 1)
                if t is None:
                    restes.append(v)
                    return v
                return v.replace(v.strip(), t)
            return re.sub(r'\{(\d+)\}', valeur, sortie)
        return None

    def defaut(self, s: str) -> str:
        """'' si le texte (sans valeur variable : des échantillons à la place) est entièrement traduit."""
        restes = []
        t = self.traduire(s.strip(), restes)
        if t is None:
            return 'non traduit'
        return f'traduit à moitié : {t}' if any(map(self.francais, restes)) else ''
