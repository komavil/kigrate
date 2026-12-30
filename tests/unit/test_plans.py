"""Exécution d'un plan par paliers : ordre, arrêt au premier échec (test, bascule), échec signalé sinon."""
import json

import pytest

from kigrate import engine, plans


class Ctx:
    def __init__(self, op):
        self.params = {'plan': 'p1', 'op': op}
        self.id, self.session = 'plan-1', {'actor': 'essai'}
        self.lines = []

    def log(self, t):
        self.lines.append(t)

    def check(self):
        pass

    def progress(self, f):
        pass

    def avance(self):
        pass


def _banc(monkeypatch, echecs=()):
    vms = [{'id': 'g1', 'name': 'a', 'tier': 1, 'state': 'synchro'},
           {'id': 'g2', 'name': 'b', 'tier': 2, 'state': 'synchro'},
           {'id': 'g3', 'name': 'c', 'tier': 2, 'state': 'migree'}]
    lances, rapports = [], []
    monkeypatch.setattr(plans, 'get', lambda pid: {'id': pid, 'options': {}})
    monkeypatch.setattr(plans, 'tiers', lambda pid: [[vms[0]], vms[1:]])
    monkeypatch.setattr(engine, 'submit', lambda op, mid, actor, session=None: lances.append(mid) or 's-' + mid)
    monkeypatch.setattr(plans, '_wait', lambda sids, ctx: [
        {'state': 'échouée' if s[2:] in echecs else 'réussie', 'error': 'x' if s[2:] in echecs else None,
         'target_name': s[2:], 'result': '{}'} for s in sids])
    monkeypatch.setattr(plans.db, 'x', lambda sql, args: rapports.append(args))
    return lances, rapports


def test_paliers_dans_l_ordre_et_vm_non_eligibles_ignorees(monkeypatch):
    lances, rapports = _banc(monkeypatch)
    r = plans.run_plan(Ctx('sync'))
    assert lances == ['g1', 'g2'] and r['ok'] and rapports[-1][5] == 1


def test_retour_en_ordre_inverse(monkeypatch):
    lances, _ = _banc(monkeypatch)
    monkeypatch.setattr(plans, 'tiers', lambda pid: [[{'id': 'g1', 'name': 'a', 'tier': 1, 'state': 'basculee'}],
                                                     [{'id': 'g2', 'name': 'b', 'tier': 2, 'state': 'basculee'}]])
    plans.run_plan(Ctx('rollback'))
    assert lances == ['g2', 'g1']


def test_bascule_arretee_au_premier_palier_en_echec(monkeypatch):
    lances, rapports = _banc(monkeypatch, echecs={'g1'})
    with pytest.raises(engine.EngineError):
        plans.run_plan(Ctx('cutover'))
    assert lances == ['g1'] and rapports[-1][5] == 0


def test_preparation_poursuivie_mais_echec_signale(monkeypatch):
    lances, rapports = _banc(monkeypatch, echecs={'g2'})
    with pytest.raises(engine.EngineError, match='g2'):
        plans.run_plan(Ctx('prepare'))
    assert lances == ['g1', 'g2'] and rapports[-1][5] == 0
    assert [v['ok'] for v in json.loads(rapports[-1][6])['vms']] == [True, False]


def test_execution_invite_tolere_un_redemarrage_de_l_agent(monkeypatch):
    from kigrate import proxmox

    p = object.__new__(proxmox.Pve)
    p.node = 'n'
    p._requete = lambda *a, **k: (200, '{"data": {"pid": 7}}')
    etats = iter([proxmox.PveError('500 QEMU guest agent is not running'),
                  proxmox.PveError('500 QEMU guest agent is not running'), {'exited': 1, 'exitcode': 0, 'out-data': 'ok'}])

    def agent(vmid, cmd, method='GET', **a):
        e = next(etats)
        if isinstance(e, Exception):
            raise e
        return e
    p.agent = agent
    monkeypatch.setattr(proxmox.time, 'sleep', lambda s: None)
    assert p.agent_exec(1, ['x'])['out'] == 'ok'
