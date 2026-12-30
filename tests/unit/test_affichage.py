"""Affichage : aucune valeur vide écrite à l'écran, et contrôle des traductions qui juge le texte obtenu."""
import re
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parents[2]
STATIC = RACINE / 'server' / 'kigrate' / 'static'
sys.path.insert(0, str(RACINE / 'tools' / 'i18n'))

from traduction import Dictionnaire  # noqa: E402


def _arguments(src, i):
    """Arguments de l'appel ouvert juste avant `i`, réduits à leur texte de premier niveau (ni chaînes, ni appels)."""
    pile, args, cur, q = [], [], '', None
    while i < len(src):
        c = src[i]
        if q:
            if c == '\\':
                i += 1
            elif q == '`' and src.startswith('${', i):
                pile.append('`')
                q, i = None, i + 1
            elif c == q:
                q = None
        elif c in '\'"`':
            q = c
        elif src.startswith('//', i):
            i = src.index('\n', i)
        elif c in '([{':
            pile.append(c)
        elif c in ')]}':
            if not pile:
                return [*args, cur]
            if pile.pop() == '`':
                q = '`'
        elif c == ',' and not pile:
            args.append(cur)
            cur = ''
        elif not pile:
            cur += c
        i += 1
    return args


def ajouts_vides(src):
    """append() du navigateur écrit « null », « undefined » ou « false » : une partie facultative passe par K.add."""
    return [src.count('\n', 0, m.start()) + 1 for m in re.finditer(r'\.(?:append|prepend|replaceChildren|replaceWith|before|after)\(', src)
            if any(re.search(r'\b(null|undefined|false)\b|&&', a) for a in _arguments(src, m.end()))]


def test_controle_des_ajouts():
    assert ajouts_vides("K.clear(b).append(h('p', {}, x ? 1 : null), ok ? K.dsection('a, b', K.x(d)) : null);") == [1]
    assert ajouts_vides('b.append(it, can("admin") && h("p"));') == [1]
    assert not ajouts_vides("b.append(h('p', {}, x ? a : null), `${x ? 1 : null}`, y ? 'null' : '');\nK.add(b, x ? a : null);")


def test_aucune_valeur_vide_affichee():
    fautes = [f'{f.relative_to(STATIC)}:{n}' for f in sorted([STATIC / 'app.js', *(STATIC / 'pages').glob('*.js')])
              for n in ajouts_vides(f.read_text(encoding='utf-8'))]
    assert not fautes, f'append() avec une valeur qui peut être vide, utiliser K.add : {fautes}'


def test_motif_general_ne_suffit_pas():
    d = Dictionnaire({'Disque lié': 'Bound disk', 'libre': 'free'}, [[r'([\s\S]*?) : ([\s\S]*?)', '{1}: {2}']])
    assert d.defaut('Disque lié : libre') == ''
    assert d.defaut('Disque lié : sda1') == ''
    assert d.defaut('Disque lié : un disque libre').startswith('traduit à moitié')
    assert d.defaut('Un disque') == 'non traduit'
