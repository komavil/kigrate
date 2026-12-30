# SPDX-License-Identifier: AGPL-3.0-or-later
"""File des opérations et travaux annoncés au système : aucune migration coupée par un redémarrage ou une mise en service,
aucune opération perdue pendant la pause. Le côté root (attente, pause posée) est essayé dans appliance/tests."""
import json
import os
import re
import sqlite3
import time
import types
from pathlib import Path

import pytest
from ksocle.admin import Refus
from ksocle.appliance import travaux

from kigrate import config, db, engine, jobs, plans, sauvegarde, transfer, vsphere


@pytest.fixture
def ici(tmp_path, monkeypatch):
    """Base et dossier des travaux d'essai ; `poser` et `lever` : la pause, comme le moteur root."""
    monkeypatch.setattr(config, 'VAR', str(tmp_path / 'var'))
    monkeypatch.setattr(config, 'DB', str(tmp_path / 'var' / 'kigrate.sqlite'))
    os.makedirs(config.VAR)
    db.init()
    pause = tmp_path / 'pause.json'
    monkeypatch.setenv('KIGRATE_PAUSE', str(pause))
    travaux.demarrer(Path(config.VAR), 'kigrate')
    jobs._running.clear()
    x = types.SimpleNamespace(
        d=Path(config.VAR) / 'travaux', lever=lambda: pause.unlink(missing_ok=True),
        poser=lambda: pause.write_text(json.dumps({'fin': time.clock_gettime(time.CLOCK_BOOTTIME) + 600})))
    yield x
    travaux._dossier, travaux._pause = None, ''
    db.conn().close()
    db._local.c = None


@pytest.fixture
def file(ici, monkeypatch):
    ici.vus = []
    monkeypatch.setitem(jobs.KINDS, 'mig-sync', lambda ctx: ici.vus.append((ctx.session['target'], annonces(ici))))
    return ici


def annonces(ici) -> list[str]:
    return sorted(p.name.split('-')[0] for p in ici.d.iterdir()) if ici.d.is_dir() else []


def etat(sid):
    return db.one('SELECT state FROM session WHERE id=?', (sid,))['state']


def session(sid, kind='mig-sync', target='m'):
    db.x("INSERT INTO session(id, kind, target, target_name, actor, state, created) VALUES(?,?,?,'vm','a','en cours',1)", (sid, kind, target))


def test_chaque_sorte_d_operation_a_son_travail():
    assert set(jobs.TRAVAUX) == set(jobs.KINDS)


def test_operation_annoncee_jusqu_a_sa_fin(file):
    sid = jobs.submit('mig-sync', 'm1', 'vm1', 'a', {})
    pris = jobs._pick()
    assert etat(sid) == 'en cours' and annonces(file) == ['replication']
    jobs._run(*pris)
    assert file.vus == [('m1', ['replication'])] and annonces(file) == [] and etat(sid) == 'réussie'


def test_seul_un_avancement_reel_prouve_qu_elle_vit(ici, monkeypatch):
    """La durée se compte depuis le dernier octet copié : une copie figée au même pourcentage ne donne aucune preuve."""
    t = [0.0]
    monkeypatch.setattr(travaux, 'time', types.SimpleNamespace(monotonic=lambda: t[0]))
    session('s1')
    ctx = jobs.Ctx({'id': 's1', 'params': '{}'}, travaux.ouvrir('replication'))
    [f] = ici.d.iterdir()

    def prouve(geste) -> bool:
        os.utime(f, (1, 1))
        t[0] += 3600
        geste()
        return f.stat().st_mtime > 1
    assert prouve(lambda: ctx.progress(.5)) and not prouve(lambda: ctx.progress(.5)) and prouve(lambda: ctx.progress(.6))
    assert prouve(lambda: ctx.log('étape franchie')) and prouve(lambda: ctx.avance(4096, None))
    ctx.travail.fermer()
    ctx.avance()
    assert annonces(ici) == []


def test_octets_du_retour_et_vmotion_donnent_la_preuve(monkeypatch):
    s = Path(engine.__file__).read_text()
    assert re.search(r'def prog\(.*\n\s+s\.ctx\.avance\(\)', s)
    assert re.search(r'transfer\.pull\([^)]*\), ext, info\[\'device\'\], progress=s\.ctx\.avance', s) and 'progress' in transfer.pull.__code__.co_varnames
    vus = []
    infos = [types.SimpleNamespace(state='running', progress=p) for p in (10, 10, 55)] + [types.SimpleNamespace(state='success', result='ok')]
    monkeypatch.setattr(vsphere.time, 'sleep', lambda n: infos.pop(0))
    c = vsphere.Conn.__new__(vsphere.Conn)
    monkeypatch.setattr(vsphere.Conn, 'nics', lambda self, vm: [])
    tache = type('T', (), {'info': property(lambda self: infos[0])})()
    vm = types.SimpleNamespace(RelocateVM_Task=lambda **k: tache)
    dst = {'username': 'u', 'instance_uuid': 'i', 'host': 'h'}
    assert c.relocate_cross_vc(vm, dst, 'p', 'x', 'h', 'p', 'd', 'f', [], log=lambda t: None, progress=vus.append) == 'ok'
    assert vus == [.1, .55]                                 # figée au même pourcentage : pas une preuve


def test_plan_avance_avec_ses_operations(ici, monkeypatch):
    for i in ('a', 'b'):
        session(i, target=i)
    vus, tours = [], []

    def tour(_):
        tours.append(1)
        if len(tours) == 3:
            db.x("UPDATE session SET progress=0.5 WHERE id='b'")
        if len(tours) == 6:
            db.x("UPDATE session SET state='réussie'")
    monkeypatch.setattr(plans.time, 'sleep', tour)
    plans._wait(['a', 'b'], types.SimpleNamespace(check=lambda: None, avance=lambda: vus.append(len(tours))))
    assert vus == [0, 3]                                    # une opération figée fige le plan


def test_passe_echue_pendant_la_pause_part_apres(file, monkeypatch):
    """Réplication continue : la passe attend la fin de la mise en service, une seule fois, sans être perdue."""
    db.x("INSERT INTO plan(id, name, src, dst, method, options, created, updated) VALUES('p','p','s','d','replication','{\"rpo_minutes\": 15}',1,1)")
    db.x("INSERT INTO migration(id, plan_id, src_ref, name, state, last_sync, created, updated) VALUES('m1','p','r','vm1','synchro',1,1,1)")
    file.poser()
    [sid] = plans.tick()
    assert plans.tick() == [] and jobs._pick() is None and etat(sid) == 'en attente' and annonces(file) == []
    # service relancé par la bascule : la file est gardée, la pause court encore
    monkeypatch.setattr(jobs.threading, 'Thread', lambda **k: types.SimpleNamespace(start=lambda: None))
    jobs.start()
    assert etat(sid) == 'en attente' and jobs._pick() is None
    file.lever()
    jobs._run(*jobs._pick())
    assert etat(sid) == 'réussie' and file.vus == [('m1', ['replication'])]


def test_plan_commence_va_au_bout_malgre_la_pause(file, monkeypatch):
    """Travail accepté avant la pause : ses opérations ne sont pas suspendues ; une autre, si."""
    jobs._running.add('plan-1')
    autre = jobs.submit('mig-sync', 'm0', 'vm0', 'a', {})
    sienne = jobs.submit('mig-sync', 'm1', 'vm1', 'a', {'plan_session': 'plan-1'})
    file.poser()
    session('plan-1', 'plan', 'p')
    vus, ouvrir = [], travaux.ouvrir
    monkeypatch.setattr(travaux, 'ouvrir', lambda *a, **k: vus.append(a) or ouvrir(*a, **k))
    s, t = jobs._pick()
    assert len(vus) == 1 and s['id'] == sienne and annonces(file) == ['replication'] and jobs._pick() is None and etat(autre) == 'en attente'
    jobs._run(s, t)
    jobs._running.clear()
    orpheline = jobs.submit('mig-sync', 'm2', 'vm2', 'a', {'plan_session': 'plan-1'})
    assert jobs._pick() is None and etat(orpheline) == 'en attente'


def test_annonce_toujours_retiree(file, monkeypatch):
    sid = jobs.submit('mig-sync', 'm1', 'vm1', 'a', {})
    vraie = db.x
    monkeypatch.setattr(jobs.db, 'x', lambda sql, a=(): 1 / 0 if 'started' in sql else vraie(sql, a))
    with pytest.raises(ZeroDivisionError):
        jobs._pick()
    assert annonces(file) == [] and not jobs._running
    monkeypatch.setattr(jobs.db, 'x', vraie)
    pris = jobs._pick()
    monkeypatch.setattr(jobs, 'Ctx', lambda *a: 1 / 0)      # erreur juste après l'ouverture
    with pytest.raises(ZeroDivisionError):
        jobs._run(*pris)
    assert annonces(file) == [] and not jobs._running and sid


def test_operation_impossible_a_annoncer_attend(file):
    """Une migration que le système ne verrait pas pourrait être coupée : elle ne commence pas."""
    file.d.write_text('')
    sid = jobs.submit('mig-sync', 'm1', 'vm1', 'a', {})
    with pytest.raises(OSError):
        jobs._pick()
    assert etat(sid) == 'en attente' and not jobs._running


def test_la_file_survit_a_une_erreur(file, monkeypatch):
    tours = []
    monkeypatch.setattr(jobs, '_pick', lambda: tours.append(1) or 1 / 0)
    monkeypatch.setattr(jobs, '_stop', types.SimpleNamespace(is_set=lambda: len(tours) > 2, wait=lambda n: None))
    jobs._worker()
    assert len(tours) == 3


def test_fin_de_session_jamais_perdue(file, monkeypatch):
    """Base occupée au moment de clore : la vraie fin est écrite au tour suivant ; une session sans fil est close."""
    sid = jobs.submit('mig-sync', 'm1', 'vm1', 'a', {})
    s, t = jobs._pick()
    vraie, panne = db.x, [True]

    def x(sql, a=()):
        if panne[0]:
            raise sqlite3.OperationalError('database is locked')
        return vraie(sql, a)
    monkeypatch.setattr(jobs.db, 'x', x)
    jobs._run(s, t)
    jobs._orphelines()
    assert etat(sid) == 'en cours' and annonces(file) == [] and not jobs._running
    panne[0] = False
    session('perdue', target='m2')
    session('vivante', target='m3')
    jobs._running.add('vivante')
    tours = []
    monkeypatch.setattr(jobs, '_stop', types.SimpleNamespace(is_set=lambda: len(tours) > 0, wait=lambda n: tours.append(n)))
    jobs._worker()
    assert etat(sid) == 'réussie' and etat('perdue') == 'échec' and etat('vivante') == 'en cours' and not jobs._fins
    jobs._running.clear()


def test_restauration_annoncee_et_refusee_pendant_la_pause(ici, monkeypatch):
    vus = []
    monkeypatch.setattr(sauvegarde.ab, 'restaurer', lambda *a, **k: vus.append(annonces(ici)) or 1 / 0)
    with pytest.raises(ZeroDivisionError):
        sauvegarde.restaurer('/x/y.kbak', 'phrase', 'a')
    assert vus == [['restauration']] and annonces(ici) == []
    ici.poser()
    with pytest.raises(Refus):
        sauvegarde.restaurer('/x/y.kbak', 'phrase', 'a')
    assert len(vus) == 1
