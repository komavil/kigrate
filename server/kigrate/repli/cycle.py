# SPDX-License-Identifier: AGPL-3.0-or-later
"""Cycle d'une réplique (migration kigrate ou réplique PCA kastel), même automate pour les deux applis.

    inventoriee → sync → synchro ⇄ test (test-cancel)
                          synchro / retour → cutover → basculee
                          basculee → rollback → retour (réplication inverse, source éteinte)
                          retour → confirm-return → synchro (la source reprend, réplication directe)
                          basculee → confirm → migree (la réplique devient la production, cycle terminé)

Invariant : jamais une VM allumée des deux côtés. La source ne tourne qu'en inventoriee, synchro, test (la copie de
test est démarrée sur un réseau isolé, pas la réplique elle-même dans son réseau de production) ; la réplique ne
tourne qu'en test (réseau isolé), basculee et migree."""
from __future__ import annotations

ETATS = ('inventoriee', 'synchro', 'test', 'basculee', 'retour', 'migree')

# opération → (états de départ permis, état d'arrivée ; None : inchangé)
OPERATIONS = {
    'sync': (('inventoriee', 'synchro', 'retour', 'basculee'), None),
    'test': (('synchro', 'retour'), 'test'),
    'test-cancel': (('test',), 'synchro'),
    'cutover': (('synchro', 'retour'), 'basculee'),
    'rollback': (('basculee',), 'retour'),
    'confirm-return': (('retour',), 'synchro'),
    'confirm': (('basculee',), 'migree'),
}

# côté qui peut être allumé dans chaque état (réseau de production)
ALLUMEE = {'inventoriee': 'source', 'synchro': 'source', 'test': 'source', 'basculee': 'replique',
           'retour': None, 'migree': 'replique'}


class CycleError(ValueError):
    pass


def permis(op: str, etat: str) -> bool:
    o = OPERATIONS.get(op)
    return bool(o) and etat in o[0]


def suivant(op: str, etat: str) -> str:
    """État après l'opération ; CycleError si elle n'est pas permise dans cet état."""
    if op not in OPERATIONS:
        raise CycleError(f'opération inconnue {op}')
    depart, arrivee = OPERATIONS[op]
    if etat not in depart:
        raise CycleError(f'{op} impossible dans l\'état {etat} (permis : {", ".join(depart)})')
    if op == 'sync' and etat == 'inventoriee':
        return 'synchro'
    return arrivee or etat


def sens_sync(etat: str) -> str:
    """Sens de la réplication d'une passe « sync » : directe (source → réplique) ou inverse (réplique → source)."""
    if etat in ('inventoriee', 'synchro', 'retour'):
        return 'directe'
    if etat == 'basculee':
        return 'inverse'
    raise CycleError(f'aucune réplication dans l\'état {etat}')


def allumage_permis(etat: str, cote: str) -> bool:
    """Le côté `cote` (« source » ou « replique ») peut-il être démarré sur son réseau de production ?"""
    if cote not in ('source', 'replique'):
        raise CycleError('côté : source ou replique')
    return ALLUMEE.get(etat) == cote


def controle_deux_cotes(source_allumee: bool, replique_allumee: bool) -> None:
    """Lève si les deux côtés sont allumés en même temps (à appeler avant chaque démarrage)."""
    if source_allumee and replique_allumee:
        raise CycleError('source et réplique allumées en même temps : démarrage refusé')
