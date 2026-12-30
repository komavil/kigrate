# SPDX-License-Identifier: AGPL-3.0-or-later
"""Copies longues et bascules interrompues : preuve d'avancement pendant la remise à zéro d'une zone sur le nœud, repères CBT gardés
malgré une consolidation qui échoue, bascule et annulation reprises à la bonne étape. Hyperviseurs simulés."""
import json
import os
import subprocess
import sys
import time
import types

import pytest

from kigrate import db, engine, jobs, node_agent, plans, transfer, vsphere
from test_file_operations import ici  # noqa: F401 - base et dossiers d'essai

AGENT, PASSE = node_agent.__file__, engine.forward_pass


# ============================================================================================== avancement
def _pousser(tmp_path, monkeypatch, agent, zones, **k):
    src, dst = tmp_path / 'src', tmp_path / 'dst'
    src.write_bytes(os.urandom(4096))
    with open(dst, 'wb') as f:
        f.truncate(16 << 30)
    monkeypatch.setattr(transfer.sshnode, 'popen', lambda host, cmd, **kw: subprocess.Popen([sys.executable, str(agent), 'write', str(dst)], **kw))
    return transfer.push(str(src), [[0, 4096]], 'noeud', str(dst), zero_extents=zones, **k)


def test_remise_a_zero_donne_la_preuve(tmp_path, monkeypatch):
    """Rien ne transite pendant ce temps : c'est le nœud qui signale chaque zone vraiment traitée."""
    agent = tmp_path / 'agent.py'
    with open(AGENT, encoding='utf-8') as f:
        agent.write_text(f.read().replace('PAS_AVANCE = 5.0', 'PAS_AVANCE = 0.0'))
    vus = []
    r = _pousser(tmp_path, monkeypatch, agent, [[1 << 30, 12 << 30]], avance=lambda: vus.append(1))
    assert len(vus) >= 12 and r['zero'] == 12 << 30


def test_agent_precedent_toujours_compris(tmp_path, monkeypatch):
    agent = tmp_path / 'agent.py'
    agent.write_text('import hashlib, json, struct, sys\nd = sys.stdin.buffer.read()\nh = hashlib.sha256(struct.pack(">Q", 0) + d[17:17 + 4096])\n'
                     'print(json.dumps({"ok": True, "written": 4096, "sha256": h.hexdigest()}))\n')
    vus = []
    assert _pousser(tmp_path, monkeypatch, agent, None, avance=lambda: vus.append(1))['bytes'] == 4096 and vus == []
    agent.write_text('import sys\nsys.stdin.buffer.read()\nprint("[]")\n')
    with pytest.raises(transfer.TransferError, match='réponse de l\'agent absente'):
        _pousser(tmp_path, monkeypatch, agent, None)


def test_noeud_qui_se_repete_ne_prouve_rien(tmp_path, monkeypatch):
    agent = tmp_path / 'agent.py'
    agent.write_text('import sys, time\nsys.stdin.buffer.read()\nfor n in (1, 1, 1, 2, "x", True, 2):\n    print(\'{"avance": %s}\' % (\'"x"\' if n == "x" else str(n).lower()))\n'
                     'sys.stdout.flush()\ntime.sleep(60)\n')
    vus = []
    # annulable pendant que le nœud finit d'écrire
    with pytest.raises(transfer.TransferError, match='annulé'):
        _pousser(tmp_path, monkeypatch, agent, None, avance=lambda: vus.append(1), cancel=lambda: len(vus) >= 2)
    assert len(vus) == 2


def test_grande_zone_decoupee(tmp_path, monkeypatch):
    zones = []
    monkeypatch.setattr(node_agent, 'zero_range', lambda fd, off, ln, blk: zones.append((off, ln)))
    dst = tmp_path / 'd'
    with open(dst, 'wb') as f:
        f.truncate(8 << 30)
    flux = tmp_path / 'f'
    R = node_agent.REC
    flux.write_bytes(node_agent.MAGIC + R.pack(3, 4096, (2 << 30) + 5) + R.pack(0, 0, 0) + (0).to_bytes(8, 'big'))
    with open(flux, 'rb') as f:
        monkeypatch.setattr(node_agent.sys, 'stdin', types.SimpleNamespace(buffer=f))
        node_agent.cmd_write(str(dst))
    assert zones == [(4096, 1 << 30), (4096 + (1 << 30), 1 << 30), (4096 + (2 << 30), 5)]


def test_consolidation_attendue_tant_qu_elle_avance(monkeypatch):
    """Cinq heures, une progression toutes les demi-heures : attendue ; figée une heure : délai dépassé."""
    t, vus = [0.0], []
    monkeypatch.setattr(vsphere, 'time', types.SimpleNamespace(time=lambda: t[0], sleep=lambda n: t.__setitem__(0, t[0] + 60)))

    class Tache:
        fige = None

        @property
        def info(self):
            fait = t[0] >= 5 * 3600 and self.fige is None
            return types.SimpleNamespace(state='success' if fait else 'running', progress=self.fige or int(t[0] / 1800), result=None)
    snap = types.SimpleNamespace(RemoveSnapshot_Task=lambda **k: tache)
    c = vsphere.Conn.__new__(vsphere.Conn)
    tache = Tache()
    c.remove_snapshot(snap, vus.append)
    assert len(vus) == 10
    tache.fige = 7
    with pytest.raises(vsphere.VsphereError, match='délai dépassé'):
        c.remove_snapshot(snap)


# ============================================================================================== banc
class Vm:
    """VM source ; la reprise lit son état réel."""
    name = 'vm1'

    def __init__(self, etat='poweredOn'):
        self.runtime = types.SimpleNamespace(powerState=etat)


class Pve:
    host = 'noeud'

    def __init__(self, b):
        self.b, self.etat, self.taches = b, 'stopped', ('', '')

    def vm_status(self, vmid):
        return {'status': self.etat}

    def dernier_demarrage(self, vmid):
        return self.taches

    def start(self, vmid):
        self.b.fait('demarrer cible')
        assert self.b.vm.runtime.powerState == 'poweredOff', 'deux VM démarrées'
        self.etat, self.taches = 'running', ('UPID:2', 'OK')

    def shutdown(self, vmid, **k):
        self.b.fait('arreter cible')
        self.etat = 'stopped'

    def path(self, volid):
        return volid


class Coupure(BaseException):
    """Arrêt brutal du service : aucun « except Exception » ne s'exécute."""


class Banc:
    def __init__(self, mp):
        self.gestes, self.coupe, self.panne, self.vm = [], None, None, Vm()
        self.pve = Pve(self)
        self.ctx = types.SimpleNamespace(avance=lambda *a: None, check=lambda: None, log=lambda t: None)
        for nom in ('lock_source', 'unlock_source', 'lock_target', 'unlock_target', 'snapshot_targets', 'drop_target_snaps', 'reset_source_tracking'):
            mp.setattr(engine, nom, lambda s, *a, _n=nom: self.fait(_n))
        mp.setattr(engine, 'source_allocation', lambda s, vm: {})
        mp.setattr(engine, 'forward_pass', lambda s, final=False: self.fait('passe finale' if final else 'passe') or {'seconds': 1, 'bytes': 1})
        mp.setattr(engine, 'reverse_pass', self.retour)
        for nom in ('boot_and_network', 'wait_ping'):
            mp.setattr(engine, nom, lambda *a, **k: time.time())
        mp.setattr(engine, 'run_checks', lambda *a: [])
        mp.setattr(engine, 'primary_ip', lambda m: '192.0.2.1')
        now = int(time.time())
        db.conn().execute('PRAGMA foreign_keys=OFF')
        db.x("INSERT INTO migration(id, plan_id, src_ref, src_uuid, name, tier, state, options, target, created, updated) "
             "VALUES('g1','p','r','u','vm1',1,'synchro','{}',?,?,?)", (json.dumps({'vmid': 101, 'prepared': 1, 'disks': []}), now, now))

    def fait(self, quoi):
        self.gestes.append(quoi)
        if quoi == self.coupe:
            self.coupe = None
            raise Coupure(quoi)
        if quoi == self.panne:
            self.panne = None
            raise engine.EngineError(quoi)

    def retour(self, s, final=False):
        if final:
            s.m['repl'].setdefault('reverse', {})['alloc'] = {'x': 'modifiée en mémoire'}
        self.fait('retour final' if final else 'retour')
        return {'seconds': 1, 'bytes': 1}

    def eteindre(self, vm, **k):
        self.fait('arreter source')
        vm.runtime.powerState = 'poweredOff'
        return 1.0

    def allumer(self, vm):
        self.fait('demarrer source')
        assert self.pve.etat == 'stopped', 'deux VM démarrées'
        vm.runtime.powerState = 'poweredOn'

    def lancer(self, fn):
        self.gestes.clear()
        s = types.SimpleNamespace(m=engine.migration('g1'), pve=self.pve, vm=lambda: self.vm, opts={'shutdown_timeout': 0}, steps=[], ctx=self.ctx,
                                  dst={'name': 'd'}, plan={'id': 'p'}, log=lambda t: None, step=lambda *a, **k: None,
                                  vc=types.SimpleNamespace(shutdown_guest=self.eteindre, power_on=self.allumer))
        return fn(s)

    @property
    def m(self):
        return engine.migration('g1')


@pytest.fixture
def b(ici, monkeypatch):  # noqa: F811
    return Banc(monkeypatch)


# ============================================================================================== bascule
@pytest.mark.parametrize('ou', ['arreter source', 'lock_source', 'passe finale', 'snapshot_targets', 'unlock_target'])
def test_bascule_coupee_avant_le_demarrage_de_la_cible(b, ou):
    b.coupe = ou
    with pytest.raises(Coupure):
        b.lancer(engine.cutover)
    assert b.m['repl']['pending']['etape'] == 'arret'
    assert len(engine.resume_interrupted()) == 1 and engine.resume_interrupted() == []        # une seule reprise en file
    b.lancer(engine.recover)
    assert b.vm.runtime.powerState == 'poweredOn' and b.pve.etat == 'stopped' and 'demarrer cible' not in b.gestes
    assert 'unlock_source' in b.gestes and 'pending' not in b.m['repl'] and b.m['state'] == 'synchro'


def test_reprise_elle_meme_coupee(b):
    """Le repère n'est retiré qu'une fois la source démarrée."""
    b.coupe = 'passe finale'
    with pytest.raises(Coupure):
        b.lancer(engine.cutover)
    b.coupe = 'unlock_source'
    with pytest.raises(Coupure):
        b.lancer(engine.recover)
    assert b.m['repl']['pending']
    b.lancer(engine.recover)
    assert b.vm.runtime.powerState == 'poweredOn' and 'pending' not in b.m['repl']


def test_bascule_en_echec_revient_a_la_source(b):
    b.panne = 'passe finale'
    with pytest.raises(engine.EngineError):
        b.lancer(engine.cutover)
    assert b.vm.runtime.powerState == 'poweredOn' and 'pending' not in b.m['repl'] and 'demarrer cible' not in b.gestes


def test_cible_demarree_avant_la_coupure(b, monkeypatch):
    vrai = engine.save
    monkeypatch.setattr(engine, 'save', lambda m, **k: b.fait('état basculee') if k.get('state') == 'basculee' and b.coupe else vrai(m, **k))
    b.coupe = 'état basculee'
    with pytest.raises(Coupure):
        b.lancer(engine.cutover)
    assert b.m['repl']['pending']['etape'] == 'demarrage' and b.pve.etat == 'running'
    # éteinte entre-temps : elle porte peut-être des données plus récentes, rien n'est démarré, le repère reste
    b.pve.etat = 'stopped'
    with pytest.raises(engine.EngineError, match='a démarré puis s\'est arrêtée'):
        b.lancer(engine.recover)
    assert b.gestes == [] and b.m['repl']['pending'] and b.vm.runtime.powerState == 'poweredOff'
    b.pve.etat = 'running'                                  # geste demandé par le message
    b.lancer(engine.recover)
    assert b.m['state'] == 'basculee' and 'demarrer source' not in b.gestes and 'pending' not in b.m['repl']


@pytest.mark.parametrize('resultat', ['', 'start failed: QEMU exited with code 1'])
def test_cible_dont_le_demarrage_n_a_pas_eu_lieu(b, resultat):
    b.coupe = 'demarrer cible'
    with pytest.raises(Coupure):
        b.lancer(engine.cutover)
    b.pve.taches = ('UPID:2', resultat) if resultat else ('', '')
    b.lancer(engine.recover)
    assert b.vm.runtime.powerState == 'poweredOn' and b.m['state'] == 'synchro'


def test_cible_allumee_a_la_main_pendant_l_arret(b):
    b.coupe = 'passe finale'
    with pytest.raises(Coupure):
        b.lancer(engine.cutover)
    b.pve.etat = 'running'
    with pytest.raises(engine.EngineError, match='allumée hors de kigrate'):
        b.lancer(engine.recover)
    assert 'demarrer source' not in b.gestes and b.m['repl']['pending']


def test_arret_deja_demande_a_l_invite(b, monkeypatch):
    """La source s'éteint juste après la reprise du service : elle est attendue, puis redémarrée."""
    b.coupe = 'arreter source'
    with pytest.raises(Coupure):
        b.lancer(engine.cutover)
    m = b.m
    m['repl']['pending']['t_down'] = int(time.time()) + 600
    engine.save(m, repl=m['repl'])
    monkeypatch.setattr(engine.time, 'sleep', lambda n: setattr(b.vm.runtime, 'powerState', 'poweredOff'))
    b.lancer(engine.recover)
    assert 'demarrer source' in b.gestes and b.vm.runtime.powerState == 'poweredOn'


# ============================================================================================== annulation
def _basculee(b):
    b.lancer(engine.cutover)
    assert b.m['state'] == 'basculee' and 'pending' not in b.m['repl']


@pytest.mark.parametrize('ou', ['arreter cible', 'lock_target', 'retour final'])
def test_annulation_coupee_avant_la_fin_de_la_copie(b, ou):
    """La source n'a pas toutes les données : jamais démarrée. L'annulation relancée va au bout."""
    _basculee(b)
    b.coupe = ou
    with pytest.raises(Coupure):
        b.lancer(engine.rollback)
    assert b.m['repl']['pending']['etape'] == 'retour'
    with pytest.raises(engine.EngineError, match='Annuler la bascule'):
        b.lancer(engine.recover)
    assert b.gestes == [] and b.vm.runtime.powerState == 'poweredOff'
    assert b.m['state'] == 'basculee' and 'pending' not in b.m['repl']
    b.lancer(engine.rollback)
    assert b.m['state'] == 'retour' and b.vm.runtime.powerState == 'poweredOn' and b.pve.etat == 'stopped'


def test_annulation_en_echec_dit_quoi_faire(b):
    _basculee(b)
    b.panne = 'retour final'
    with pytest.raises(engine.EngineError, match='ne pas démarrer la source'):
        b.lancer(engine.rollback)
    # les zones allouées modifiées par la passe interrompue ne sont pas gardées : la suivante les remettrait mal à zéro
    assert b.m['repl']['reverse'] == {'gen': 0, 'alloc': {}} and 'demarrer source' not in b.gestes
    b.lancer(engine.rollback)
    assert b.m['state'] == 'retour'


def test_annulation_coupee_apres_la_copie(b):
    _basculee(b)
    b.coupe = 'reset_source_tracking'
    with pytest.raises(Coupure):
        b.lancer(engine.rollback)
    assert b.m['repl']['pending']['etape'] == 'source'
    b.pve.etat = 'running'
    with pytest.raises(engine.EngineError, match='démarrage de la source refusé'):
        b.lancer(engine.recover)
    b.pve.etat = 'stopped'
    b.lancer(engine.recover)
    assert b.m['state'] == 'retour' and b.vm.runtime.powerState == 'poweredOn' and 'pending' not in b.m['repl']


def test_repere_pris_en_compte_par_le_planificateur(b):
    db.x("INSERT INTO plan(id, name, src, dst, method, options, created, updated) VALUES('p','p','s','d','replication','{\"rpo_minutes\": 15}',1,1)")
    m = b.m
    engine.save(m, repl={'pending': {'op': 'cutover', 'etape': 'arret', 't_down': 1}})
    assert plans.tick() == []
    engine.save(m, repl={})
    assert len(plans.tick()) == 1 and jobs.active_for('g1')


# ============================================================================================== repères CBT
def test_reperes_gardes_si_la_consolidation_echoue(b, monkeypatch):
    m = b.m
    engine.save(m, target={'vmid': 101, 'disks': [{'key': 2000, 'volid': 'v'}, {'key': 2001, 'volid': 'w'}]})
    monkeypatch.setattr(engine.hotadd, 'self_vm', lambda vc: None)
    monkeypatch.setattr(engine.hotadd, 'attach', lambda *a: {'device': '/dev/x'})
    monkeypatch.setattr(engine.hotadd, 'detach', lambda *a: None)
    pannes, avances, agents = [], [], []
    monkeypatch.setattr(engine.sshnode, 'ensure_agent', agents.append)

    def push(dev, areas, host, dst, avance=None, **k):
        if pannes and dst == 'w':
            raise transfer.TransferError('réseau')
        avance()
        return {'bytes': 1, 'sent': 1, 'zero': 0, 'seconds': 1, 'mib_s': 1}
    monkeypatch.setattr(engine.transfer, 'push', push)

    def consolider(snap, progress=None):
        progress(.5)
        raise vsphere.VsphereError('suppression du snapshot : délai dépassé')
    vc = types.SimpleNamespace(ensure_cbt=lambda *a: None, snapshot=lambda *a: 'snap', remove_snapshot=consolider, changed_areas=lambda *a: [[0, 65536]],
                               snapshot_disks=lambda s: [{'key': k, 'label': str(k), 'capacity': 65536, 'change_id': f'id-{k}'} for k in (2000, 2001)])
    s = types.SimpleNamespace(m=m, vc=vc, pve=b.pve, vm=lambda: b.vm, opts={}, log=lambda t: None,
                              ctx=types.SimpleNamespace(check=lambda: None, avance=lambda *a: avances.append(1), progress=lambda p: None,
                                                        cancel=types.SimpleNamespace(is_set=lambda: False)))
    with pytest.raises(vsphere.VsphereError, match='délai dépassé'):
        PASSE(s)
    r = b_repl()
    assert r['disks'] == {'2000': 'id-2000', '2001': 'id-2001'} and r['passes'] == 1 and len(avances) == 3
    assert agents == ['noeud']                              # agent de nœud à jour avant chaque passe
    # deuxième disque en échec : le repère du premier est gardé, pas le sien
    engine.save(m, repl={})
    pannes.append(1)
    with pytest.raises(vsphere.VsphereError):
        PASSE(s)
    assert b_repl()['disks'] == {'2000': 'id-2000'} and 'passes' not in b_repl()


def b_repl():
    return engine.migration('g1')['repl']
