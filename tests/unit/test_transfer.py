"""Calcul des zones à copier (fusion, complément, intersection)."""
from kigrate import transfer


def test_merge_contigues_et_chevauchantes():
    assert transfer.merge([[10, 5], [0, 10], [12, 10], [40, 1]]) == [[0, 22], [40, 1]]


def test_merge_alignement():
    assert transfer.merge([[100, 10], [4000, 200]], align=4096) == [[0, 8192]]


def test_complement():
    assert transfer.complement([[0, 10], [20, 5]], 40) == [[10, 10], [25, 15]]
    assert transfer.complement([], 8) == [[0, 8]]
    assert transfer.complement([[0, 8]], 8) == []


def test_intersect():
    a = [[0, 100], [200, 100]]
    b = [[50, 200]]
    assert transfer.intersect(a, b) == [[50, 50], [200, 50]]
    assert transfer.intersect(a, []) == []


def test_zones_liberees_limitees_aux_zones_allouees_de_la_source():
    """Retour : une zone libérée sur la cible n'est remise à zéro sur la source que là où elle avait des données."""
    libre = [[0, 1 << 30]]
    allouee = [[0, 4 << 20], [512 << 20, 1 << 20]]
    z = transfer.intersect(libre, allouee)
    assert transfer.total(z) == 5 << 20
