"""Plans de migration par groupe : paliers ordonnés (les VM d'un palier basculent en parallèle, le palier suivant
attend la réussite des contrôles et le délai prévu), scripts avant / après, réplication planifiée.

Planificateur : toutes les minutes, une passe de réplication est mise en file pour chaque VM dont la dernière
passe date de plus que l'intervalle du plan (options.rpo_minutes) — réplication directe dans les états synchro et
retour, inverse dans l'état basculee (si options.reverse, actif par défaut). Pendant la mise en service d'une mise à jour, une
passe arrivée à échéance reste en file et part après (jobs._pick)."""
from __future__ import annotations

import json
import sys
import threading
import time

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from . import adresses, db, engine, jobs

REF = r'^[^\x00-\x1f]{1,300}$'


class _M(BaseModel):
    model_config = ConfigDict(extra='forbid')


class Checks(_M):
    """Contrôles après démarrage (le ping est toujours fait)."""
    rdp: bool = False
    https: bool | dict = False
    ssh: bool = False
    tcp: list[int] = Field(default_factory=list, max_length=32)

    @field_validator('tcp')
    @classmethod
    def _p(cls, v):
        for p in v:
            if not 1 <= p <= 65535:
                raise ValueError(f'port {p} invalide')
        return v


class Hook(_M):
    where: Literal['appliance', 'guest'] = 'appliance'
    cmd: str = Field(min_length=1, max_length=2000)
    timeout: int = Field(default=600, ge=1, le=7200)
    continue_on_error: bool = False


class PlanOptions(_M):
    """Options d'un plan (validées à la création, à la modification et pour les options propres à une VM)."""
    @model_validator(mode='before')
    @classmethod
    def _anciennes(cls, v):
        """rdp_user : plans d'une version précédente ; le contrôle RDP n'utilise plus de compte."""
        return {k: x for k, x in v.items() if k != 'rdp_user'} if isinstance(v, dict) else v

    method: Literal['replication', 'vmotion'] = 'replication'
    storage: str | None = Field(default=None, pattern=r'^[A-Za-z0-9_.-]{1,64}$')
    bridge: str | None = Field(default=None, pattern=r'^[A-Za-z0-9_.-]{1,64}$')
    disk_bus: Literal['scsi', 'sata', 'virtio'] = 'scsi'
    windows_disk_bus: Literal['sata', 'scsi', 'virtio'] = 'sata'
    nic_model: Literal['virtio', 'e1000', 'vmxnet3'] = 'virtio'
    cpu_type: str = Field(default='x86-64-v2-AES', pattern=r'^[A-Za-z0-9_-]{1,40}$')
    rpo_minutes: int = Field(default=15, ge=0, le=1440)
    reverse: bool = True
    quiesce: bool = False
    compress: bool = False
    force_poweroff: bool = False
    shutdown_timeout: int = Field(default=600, ge=30, le=7200)
    boot_timeout: int = Field(default=900, ge=60, le=7200)
    tier_delay_s: int = Field(default=0, ge=0, le=86400)
    continue_on_error: bool = False
    target_onboot: bool = True
    source_after: Literal['keep', 'delete'] = 'keep'
    guest_user: str | None = Field(default=None, max_length=200)
    checks: Checks = Field(default_factory=Checks)
    hooks: dict[Literal['pre', 'post'], list[Hook]] = Field(default_factory=dict)
    target_folder: str | None = Field(default=None, pattern=REF)
    target_pool: str | None = Field(default=None, pattern=REF)
    target_host: str | None = Field(default=None, pattern=REF)
    target_datastore: str | None = Field(default=None, pattern=REF)

_stop = threading.Event()
fils: list[threading.Thread] = []


def get(pid: str) -> dict:
    p = db.one('SELECT * FROM plan WHERE id=?', (pid,))
    if not p:
        raise engine.EngineError(f'plan {pid} inconnu')
    p['options'] = json.loads(p['options'] or '{}')
    return p


def options_vm(d: dict) -> dict:
    """Options propres à une VM, à son ajout : mêmes règles que celles du plan ; adresse IPv4 et VMID en plus."""
    o = {x: v for x, v in d.items() if x in ('ip', 'vmid', 'guest_user', 'storage', 'bridge', 'disk_bus', 'checks')}
    ip, vmid = o.get('ip'), o.get('vmid')
    if ip and not adresses.ipv4(ip):
        raise ValueError('ip : adresse IPv4 attendue')
    if vmid and (type(vmid) is not int or not 100 <= vmid <= 999999999):
        raise ValueError('vmid : nombre de 100 à 999999999 attendu')
    PlanOptions.model_validate({x: v for x, v in o.items() if x not in ('ip', 'vmid')})
    return o


def members(pid: str) -> list[dict]:
    rows = db.q('SELECT * FROM migration WHERE plan_id=? ORDER BY tier, name', (pid,))
    for r in rows:
        for k in ('options', 'target', 'repl', 'metrics'):
            r[k] = json.loads(r[k] or '{}')
    return rows


def tiers(pid: str) -> list[list[dict]]:
    out: dict[int, list] = {}
    for m in members(pid):
        out.setdefault(m['tier'], []).append(m)
    return [out[k] for k in sorted(out)]


def _wait(sids: list[str], ctx: jobs.Ctx) -> list[dict]:
    """Attend la fin des opérations d'un palier. Le plan avance quand l'une d'elles avance (état, progression, journal)."""
    vu = None
    while True:
        ctx.check()
        rows = [db.one('SELECT id, state, error, target_name, result, progress, length(log) AS n FROM session WHERE id=?', (s,)) for s in sids]
        if all(r['state'] not in ('en attente', 'en cours') for r in rows):
            return rows
        ici = [(r['state'], r['progress'], r['n']) for r in rows]
        if ici != vu:
            vu = ici
            ctx.avance()
        time.sleep(2)


OP_STATES = {'cutover': ('synchro', 'retour'), 'rollback': ('basculee',), 'confirm': ('basculee',),
             'test': ('synchro', 'retour'), 'test-cancel': ('test',), 'sync': ('inventoriee', 'synchro', 'retour'),
             'prepare': ('inventoriee', 'synchro', 'retour'), 'confirm-return': ('retour',),
             'vmotion': ('inventoriee', 'synchro')}


@jobs.register('plan')
def run_plan(ctx: jobs.Ctx):
    """Exécute une opération sur toutes les VM du plan, palier par palier (ordre inverse pour le retour)."""
    pid, op = ctx.params['plan'], ctx.params['op']
    plan = get(pid)
    groups = tiers(pid)
    if op == 'rollback':
        groups = list(reversed(groups))
    delay = int(plan['options'].get('tier_delay_s', 0))
    summary = []
    for i, g in enumerate(groups):
        eligibles = [m for m in g if m['state'] in OP_STATES[op]]
        if not eligibles:
            continue
        ctx.log(f'palier {g[0]["tier"]} : {op} de {", ".join(m["name"] for m in eligibles)}')
        sids = [engine.submit(op, m['id'], ctx.session['actor'], ctx.id) for m in eligibles]
        rows = _wait(sids, ctx)
        ok = []
        for r in rows:
            res = json.loads(r['result'] or '{}')
            good = r['state'] == 'réussie' and res.get('ok', True)
            ok.append(good)
            summary.append({'tier': g[0]['tier'], 'vm': r['target_name'], 'state': r['state'], 'ok': good,
                            'error': r['error'], 'downtime': res.get('downtime')})
            ctx.log(f'  {r["target_name"]} : {r["state"]}{" — " + r["error"] if r["error"] else ""}')
        if not all(ok) and op in ('cutover', 'test') and not plan['options'].get('continue_on_error'):
            db.x('INSERT INTO report(id, migration_id, plan_id, op, created, ok, data) VALUES(?,?,?,?,?,?,?)',
                 (db.new_id('r'), None, pid, f'plan-{op}', int(time.time()), 0, json.dumps({'vms': summary})))
            raise engine.EngineError(f'palier {g[0]["tier"]} en échec : paliers suivants non lancés')
        if delay and i < len(groups) - 1:
            ctx.log(f'délai entre paliers : {delay} s')
            for _ in range(delay):
                ctx.check()
                ctx.avance()                     # délai voulu, borné : le plan n'est pas bloqué
                time.sleep(1)
        ctx.progress((i + 1) / len(groups))
    failed = [x['vm'] for x in summary if not x['ok']]
    db.x('INSERT INTO report(id, migration_id, plan_id, op, created, ok, data) VALUES(?,?,?,?,?,?,?)',
         (db.new_id('r'), None, pid, f'plan-{op}', int(time.time()), 0 if failed else 1, json.dumps({'vms': summary})))
    if failed:
        # paliers tous lancés (opération sans arrêt au premier échec), mais le plan n'est pas réussi
        raise engine.EngineError(f'{op} en échec pour : {", ".join(failed)}')
    return {'ok': True, 'vms': summary}


def submit(pid: str, op: str, actor: str) -> str:
    if op not in OP_STATES:
        raise engine.EngineError(f'opération inconnue {op}')
    p = get(pid)
    return jobs.submit('plan', 'plan-' + pid, p['name'], actor, {'plan': pid, 'op': op})


def tick(now: float | None = None) -> list[str]:
    now = now or time.time()
    out = []
    for p in db.q("SELECT * FROM plan WHERE state != 'archivé'"):
        o = json.loads(p['options'] or '{}')
        rpo = int(o.get('rpo_minutes', 15))
        if rpo <= 0:
            continue
        for m in db.q('SELECT id, state, last_sync, name, repl FROM migration WHERE plan_id=?', (p['id'],)):
            if m['state'] not in ('synchro', 'retour', 'basculee'):
                continue
            if (json.loads(m['repl'] or '{}') or {}).get('pending'):        # reprise à faire d'abord : la passe serait refusée
                continue
            if m['state'] == 'basculee' and not o.get('reverse', True):
                continue
            if m['last_sync'] and now - m['last_sync'] < rpo * 60:
                continue
            if jobs.active_for(m['id']):
                continue
            out.append(engine.submit('sync', m['id'], 'planificateur'))
    return out


def _loop():
    while not _stop.wait(60):
        try:
            tick()
        except Exception as e:  # noqa: BLE001 - le planificateur ne s'arrête pas sur une erreur
            print(f'kigrate planificateur : {e}', file=sys.stderr, flush=True)


def start():
    fils[:] = [threading.Thread(target=_loop, daemon=True, name='kigrate-planificateur')]
    fils[0].start()


def stop():
    _stop.set()
