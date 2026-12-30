"""Cycle de migration d'une VM VMware vSphere vers Proxmox VE.

États (colonne migration.state) :
  inventoriee → (préparation, première copie) → synchro ⇄ test → basculee → migree
                                                    ↑         ↓ annuler la bascule
                                                    └─ retour ┘ (confirmer le retour → synchro ;
                                                                annuler le retour → nouvelle bascule)

Invariant de sécurité : jamais une VM allumée des deux côtés. Avant tout démarrage de la cible, la source est
éteinte, ses cartes réseau sont déconnectées au démarrage et vCenter refuse son démarrage (DisableMethods) ; avant
tout redémarrage de la source, la cible est éteinte et verrouillée (verrou Proxmox « create », liens réseau coupés).

Réplication directe : snapshot vSphere, zones modifiées (CBT), disque gelé rattaché à l'appliance (hot-add), envoi
des zones vers les volumes Proxmox par l'agent de nœud. Réplication inverse (après la bascule) : instantanés des
volumes cibles, zones modifiées entre deux instantanés calculées par le stockage (thin_delta pour LVM-thin, flux
incrémental pour ZFS), écrites dans les disques de la source éteinte rattachés à l'appliance en écriture."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import shlex
import ssl
import subprocess
import threading
import time

from pyVmomi import vim, vmodl

from . import adresses, checks, db, guest, hotadd, infra, jobs, proxmox, sshnode, transfer, vsphere
from .repli import cycle

STATES = cycle.ETATS          # automate commun avec kastel (bibliothèque repli)
REPL_SNAP = 'kigrate-repl'
LOCK_REASON = 'kigrate : VM migrée vers {dst} ({vmid}) — démarrage refusé tant que la migration est active'
_locks: dict[str, threading.Lock] = {}


class EngineError(RuntimeError):
    pass


# ---------------------------------------------------------------------------------------------- accès
def migration(mid: str) -> dict:
    m = db.one('SELECT * FROM migration WHERE id=?', (mid,))
    if not m:
        raise EngineError(f'migration {mid} inconnue')
    for k in ('options', 'target', 'repl', 'metrics'):
        m[k] = json.loads(m[k] or '{}')
    return m


def plan_of(m: dict) -> dict:
    p = db.one('SELECT * FROM plan WHERE id=?', (m['plan_id'],))
    p['options'] = json.loads(p['options'] or '{}')
    return p


def endpoint(eid: str) -> dict:
    e = db.one('SELECT * FROM endpoint WHERE id=?', (eid,))
    if not e:
        raise EngineError(f'plateforme {eid} inconnue')
    return e


def save(m: dict, **fields):
    m.update(fields)
    sets, args = [], []
    for k in ('state', 'options', 'target', 'repl', 'metrics', 'last_sync', 'error', 'src_uuid', 'name'):
        if k in fields:
            v = fields[k]
            sets.append(f'{k}=?')
            args.append(json.dumps(v) if isinstance(v, (dict, list)) else v)
    sets.append('updated=?')
    args.append(int(time.time()))
    db.x(f'UPDATE migration SET {", ".join(sets)} WHERE id=?', (*args, m['id']))


RAPPORTS_MAX = 200         # par migration


def report(m: dict, op: str, ok: bool, data: dict):
    db.x('INSERT INTO report(id, migration_id, plan_id, op, created, ok, data) VALUES(?,?,?,?,?,?,?)',
         (db.new_id('r'), m['id'], m['plan_id'], op, int(time.time()), int(bool(ok)), json.dumps(jobs.propre_tout(data))))
    db.x('DELETE FROM report WHERE migration_id=? AND id NOT IN (SELECT id FROM report WHERE migration_id=? '
         'ORDER BY created DESC, rowid DESC LIMIT ?)', (m['id'], m['id'], RAPPORTS_MAX))


def mapping(kind: str, src: str, dst: str, ref: str) -> dict | None:
    r = db.one('SELECT * FROM mapping WHERE kind=? AND src=? AND dst=? AND src_ref=?', (kind, src, dst, ref))
    if r:
        r['spec'] = json.loads(r['spec'] or '{}')
    return r


def guest_creds(m: dict, plan: dict) -> tuple[str | None, str | None]:
    o = {**plan['options'], **m['options']}
    user = o.get('guest_user')
    pw = db.read_secret(f'guest-{m["id"]}') or db.read_secret(f'guest-plan-{plan["id"]}')
    return user, pw


class Session:
    """Connexions vSphere et Proxmox d'une opération, journal et durées."""

    def __init__(self, m: dict, ctx: jobs.Ctx):
        self.m = m
        self.plan = plan_of(m)
        self.ctx = ctx
        self.src = endpoint(self.plan['src'])
        self.dst = endpoint(self.plan['dst'])
        if self.src['kind'] != 'vsphere':
            raise EngineError('source non vSphere : non prise en charge par ce cycle')
        self.vc = vsphere.Conn(self.src)
        self.pve = proxmox.Pve(self.dst) if self.dst['kind'] == 'proxmox' else None
        self.steps: list[dict] = []
        self.t0 = time.time()

    def log(self, msg: str):
        self.ctx.log(msg)

    def step(self, name: str, **data):
        self.steps.append({'t': round(time.time() - self.t0, 1), 'step': name, **data})
        self.log(name + (f' {json.dumps(data, default=str, ensure_ascii=False)}' if data else ''))

    def close(self):
        try:
            self.vc.close()
        finally:
            if self.pve:
                self.pve.close()

    @property
    def opts(self) -> dict:
        return {**self.plan['options'], **self.m['options']}

    def vm(self):
        return self.vc.vm_by_uuid(self.m['src_uuid'])


def lock_for(mid: str) -> threading.Lock:
    return _locks.setdefault(mid, threading.Lock())


# ---------------------------------------------------------------------------------------------- cible
def _ostype(cfg: dict) -> str:
    g = (cfg.get('guest_id') or '').lower()
    if 'windows' in g:
        if '2022' in g or '2025' in g or '11' in g or 'windows2019srvnext' in g:
            return 'win11'
        return 'win10'
    return 'l26'


def _bus(s: Session, cfg: dict) -> str:
    """Bus des disques cible. Windows : SATA par défaut (pilote AHCI de Windows, démarrage sans pilote tiers,
    recommandation de Proxmox VE) ; VirtIO SCSI au choix (option windows_disk_bus), le pilote vioscsi étant installé
    et déclaré au démarrage par la préparation."""
    if 'windows' in (cfg.get('guest_id') or '').lower():
        return s.opts.get('windows_disk_bus') or 'sata'
    return s.opts.get('disk_bus') or 'scsi'


def target_storage(s: Session, datastore: str | None) -> str:
    """Stockage cible : choix propre à la VM (options de la VM du plan), sinon correspondance du datastore, sinon
    stockage par défaut du plan."""
    if s.m['options'].get('storage'):
        return s.m['options']['storage']
    if datastore:
        mp = mapping('datastore', s.src['id'], s.dst['id'], datastore)
        if mp and mp.get('dst_ref'):
            return mp['dst_ref']
    st = s.opts.get('storage')
    if not st:
        raise EngineError(f'aucun stockage cible pour le datastore {datastore} (page Stockages de l\'assistant)')
    return st


def target_network(s: Session, network: str) -> dict:
    mp = mapping('network', s.src['id'], s.dst['id'], network)
    if mp and mp.get('dst_ref'):
        # VNet SDN : le VLAN est porté par le VNet ; pont : VLAN de la carte (spec.nic_tag) s'il est donné
        return {'bridge': mp['dst_ref'], 'tag': mp['spec'].get('nic_tag')}
    br = s.opts.get('bridge')
    if not br:
        raise EngineError(f'aucun réseau cible pour {network} (page Réseaux de l\'assistant)')
    return {'bridge': br, 'tag': None}


def target_pool_and_tags(s: Session, vm) -> tuple[str | None, list[str], int | None]:
    """Pool Proxmox (dossier vSphere), étiquettes et parts CPU (pool de ressources vSphere)."""
    pool, tags, units = None, ['kigrate'], None
    parent = vm.parent
    if isinstance(parent, vim.Folder):
        mp = mapping('folder', s.src['id'], s.dst['id'], parent._moId)
        if mp and mp.get('dst_ref'):
            pool = mp['dst_ref']
    rp = vm.resourcePool
    if rp is not None:
        mp = mapping('rpool', s.src['id'], s.dst['id'], rp._moId)
        if mp and mp.get('dst_ref'):
            if mp['spec'].get('as') == 'pool' and not pool:
                pool = mp['dst_ref']
            else:
                tags.append(mp['dst_ref'])
            units = infra.cpuunits_for(mp['spec'])
    return pool, tags, units


def build_target_config(s: Session, cfg: dict, vmid: int, test: bool = False, bridge: str | None = None) -> dict:
    """Paramètres qm de la VM cible (ou de test) à partir de la configuration vSphere."""
    efi = cfg.get('firmware') == 'efi'
    c = {'name': proxmox.vm_name(cfg['name'] + ('-test' if test else '')), 'memory': cfg['memory_mb'],
         'cores': cfg.get('cores_per_socket') or 1,
         'sockets': max(1, cfg['num_cpu'] // max(1, cfg.get('cores_per_socket') or 1)),
         'cpu': s.opts.get('cpu_type') or 'x86-64-v2-AES', 'machine': 'q35', 'bios': 'ovmf' if efi else 'seabios',
         'ostype': _ostype(cfg), 'agent': 'enabled=1', 'scsihw': 'virtio-scsi-single', 'onboot': 0,
         'smbios1': f'uuid={cfg["bios_uuid"]}', 'description': f'Migrée par kigrate depuis {s.src["host"]} '
                                                                 f'({cfg["name"]}, {cfg["uuid"]})'}
    for i, n in enumerate(cfg['nics']):
        if test:
            net = {'bridge': bridge, 'tag': None}
        else:
            net = target_network(s, n['network'])
        model = s.opts.get('nic_model') or 'virtio'
        v = f'{model}={n["mac"].upper()},bridge={net["bridge"]}'
        if net.get('tag'):
            v += f',tag={net["tag"]}'
        c[f'net{i}'] = v
    return c


def create_target(s: Session, vm, log) -> dict:
    """Crée la VM cible (éteinte, verrouillée) et ses volumes vides aux tailles des disques sources."""
    pve = s.pve
    cfg = s.vc.vm_config(vm)
    vmid = int(s.opts.get('vmid') or pve.next_vmid())
    if pve.vm_exists(vmid):
        raise EngineError(f'VMID {vmid} déjà utilisé sur la cible')
    first_ds = vm.datastore[0].name if vm.datastore else None
    storage = target_storage(s, first_ds)
    st = pve.storage_info(storage)
    if not st['replication']:
        raise EngineError(f'stockage {storage} de type {st["type"]} : la réplication exige zfspool ou lvmthin')
    c = build_target_config(s, cfg, vmid)
    pool, tags, units = target_pool_and_tags(s, vm)
    if pool:
        c['pool'] = pool
    if units:
        c['cpuunits'] = units
    c['tags'] = ';'.join(sorted(set(re.sub(r'[^a-z0-9_.+-]', '-', t.lower()) for t in tags)))
    if cfg['firmware'] == 'efi':
        c['efidisk0'] = f'{storage}:1,efitype=4m,pre-enrolled-keys={1 if cfg["secure_boot"] else 0}'
    pve.create_vm(vmid, **c)
    log(f'VM cible {vmid} ({c["name"]}) créée sur {pve.node}, stockage {storage}')
    try:
        return _target_disks(s, vm, cfg, c, vmid, storage, first_ds)
    except Exception:
        # création incomplète : rien ne doit rester sur la cible (VM et volumes déjà alloués)
        log(f'création incomplète : VM cible {vmid} supprimée')
        pve.unlock(vmid)
        pve.destroy(vmid)
        raise


def _target_disks(s: Session, vm, cfg: dict, c: dict, vmid: int, storage: str, first_ds: str | None) -> dict:
    pve = s.pve
    bus = _bus(s, cfg)
    disks = []
    by_key = {d.key: d for d in vm.config.hardware.device if isinstance(d, vim.vm.device.VirtualDisk)}
    order = sorted(cfg['disks'], key=lambda d: (d['bus'], d['unit']))
    sets = {}
    for i, d in enumerate(order):
        ds = by_key[d['key']].backing.datastore.name if by_key[d['key']].backing.datastore else first_ds
        stg = target_storage(s, ds)
        volid = pve.alloc_disk(stg, vmid, d['capacity'], i + 1)
        slot = f'{bus}{i}'
        opts = 'discard=on' + (',iothread=1,ssd=1' if bus == 'scsi' else ',ssd=1')
        sets[slot] = f'{volid},{opts}'
        disks.append({'key': d['key'], 'label': d['label'], 'capacity': d['capacity'], 'storage': stg,
                      'volid': volid, 'volname': volid.split(':', 1)[1], 'slot': slot})
    sets['boot'] = f'order={disks[0]["slot"]}' if disks else None
    pve.set_vm(vmid, **{k: v for k, v in sets.items() if v})
    pve.lock(vmid)
    return {'vmid': vmid, 'node': pve.node, 'name': c['name'], 'disks': disks, 'bus': bus,
            'config': {k: v for k, v in c.items() if k != 'description'}, 'firmware': cfg['firmware'],
            'os': 'windows' if 'windows' in (cfg['guest_id'] or '').lower() else 'linux',
            'source': {'name': cfg['name'], 'nics': cfg['nics'], 'num_cpu': cfg['num_cpu'],
                       'memory_mb': cfg['memory_mb'], 'firmware': cfg['firmware'], 'host': cfg['host'],
                       'datastore': cfg['datastore']}}


# ---------------------------------------------------------------------------------------------- réplication
def forward_pass(s: Session, final: bool = False) -> dict:
    """Une passe de réplication vSphere → Proxmox. Première passe : zones allouées ; ensuite : zones modifiées."""
    m, vc, pve = s.m, s.vc, s.pve
    vm = s.vm()
    t0 = time.time()
    if not m['target'].get('vmid'):
        save(m, target={**m['target'], **create_target(s, vm, s.log)})   # garde le relevé de la préparation
    sshnode.ensure_agent(pve.host)              # après une mise à jour de kigrate : l'agent qui signale son avancement
    vc.ensure_cbt(vm, s.log)
    appliance = hotadd.self_vm(vc)
    quiesce = bool(s.opts.get('quiesce')) and vm.runtime.powerState == 'poweredOn' and not final
    snap = vc.snapshot(vm, REPL_SNAP, quiesce)
    stats = {'bytes': 0, 'sent': 0, 'zero': 0, 'disks': []}
    repl = m['repl']
    repl.setdefault('disks', {})
    try:
        disks = vc.snapshot_disks(snap)
        tdisks = {str(d['key']): d for d in m['target']['disks']}
        allsize = sum(d['capacity'] for d in disks)
        done_before = 0
        for d in disks:
            s.ctx.check()
            t = tdisks.get(str(d['key']))
            if not t:
                raise EngineError(f'{d["label"]} : disque ajouté à la source après la première copie')
            prev = repl['disks'].get(str(d['key']))
            full = not prev
            try:
                areas = vc.changed_areas(vm, snap, d['key'], d['capacity'], prev or '*')
            except (vim.fault.FileFault, vmodl.fault.InvalidArgument, vim.fault.InvalidState) as e:
                s.log(f'{d["label"]} : suivi CBT inutilisable ({e.msg if hasattr(e, "msg") else e}) : copie complète')
                areas = vc.changed_areas(vm, snap, d['key'], d['capacity'], '*')
                full = True
            areas = transfer.merge(areas)
            zeros = transfer.complement(areas, d['capacity']) if full and t.get('written') else []
            dst = pve.path(t['volid'])
            info = hotadd.attach(vc, appliance, d, s.log)
            try:
                def prog(done, want, base=done_before):
                    s.ctx.avance()                       # octets copiés, même quand l'affichage reste à 99 %
                    s.ctx.progress(min(0.99, (base + done) / max(1, allsize)))
                res = transfer.push(info['device'], areas, pve.host, dst, progress=prog,
                                    cancel=s.ctx.cancel.is_set, compress=bool(s.opts.get('compress')),
                                    zero_extents=zeros, avance=s.ctx.avance)
            finally:
                hotadd.detach(vc, appliance, info, s.log)
            repl['disks'][str(d['key'])] = d['change_id']
            t['written'] = True
            done_before += d['capacity']
            stats['bytes'] += res['bytes']
            stats['sent'] += res['sent']
            stats['zero'] += res['zero']
            stats['disks'].append({'label': d['label'], 'full': full, **res})
            s.log(f'{d["label"]} : {res["bytes"] / 2**20:.0f} Mio ({res["zero"] / 2**20:.0f} Mio de zéros) en '
                  f'{res["seconds"]} s ({res["mib_s"]} Mio/s){" — copie complète" if full else ""}')
            # disque écrit et vérifié sur la cible : son repère est gardé tout de suite, avant la consolidation du snapshot
            # (des heures parfois) ; un échec ensuite ne fait pas tout recopier
            save(m, repl=repl, target=m['target'])
        stats['seconds'] = round(time.time() - t0, 1)
        repl['passes'] = repl.get('passes', 0) + 1
        repl['last'] = stats
        save(m, repl=repl, last_sync=int(time.time()))
    finally:
        vc.remove_snapshot(snap, s.ctx.avance)
    stats['seconds'] = round(time.time() - t0, 1)
    save(m, repl=repl)
    return stats


def _vol_snap_name(gen: int) -> str:
    return f'kgr{gen}'


def snapshot_targets(s: Session, gen: int):
    for t in s.m['target']['disks']:
        s.pve.snapshot_volume(t['storage'], t['volname'], _vol_snap_name(gen))


def drop_target_snaps(s: Session, gen: int):
    for t in s.m['target']['disks']:
        s.pve.drop_snapshot(t['storage'], t['volname'], _vol_snap_name(gen))


def _delta(s: Session, t: dict, gen_a: int, gen_b: int | None) -> dict:
    """Zones modifiées du volume t entre l'instantané gen_a et gen_b."""
    st, full = s.pve._vol(t['storage'], t['volname'])
    if st['type'] == 'lvmthin':
        b = f'{t["volname"]}-{_vol_snap_name(gen_b)}'
        q = ' '.join(shlex.quote(x) for x in ('delta', 'thin', st['vgname'],
                                             f'{t["volname"]}-{_vol_snap_name(gen_a)}', b))
        out = sshnode.agent(s.pve.host, q)
    else:
        q = ' '.join(shlex.quote(x) for x in ('delta', 'zfs', full, _vol_snap_name(gen_a), _vol_snap_name(gen_b)))
        out = sshnode.agent(s.pve.host, q)
    return json.loads(out)


def _snap_device(s: Session, t: dict, gen: int) -> str:
    st, full = s.pve._vol(t['storage'], t['volname'])
    if st['type'] == 'zfspool':
        return f'/dev/zvol/{full}@{_vol_snap_name(gen)}'
    return f'/dev/{st["vgname"]}/{t["volname"]}-{_vol_snap_name(gen)}'


def source_allocation(s: Session, vm) -> dict[str, list]:
    """Zones allouées des disques de la source éteinte (CBT « * » sur un snapshot temporaire)."""
    try:
        snap = s.vc.snapshot(vm, 'kigrate-alloc', False)
    except vsphere.VsphereError as e:
        s.log(f'zones allouées de la source illisibles ({e})')
        return {}
    try:
        out = {}
        for d in s.vc.snapshot_disks(snap):
            try:
                out[str(d['key'])] = transfer.merge(s.vc.changed_areas(vm, snap, d['key'], d['capacity'], '*'))
            except vmodl.MethodFault as e:
                s.log(f'{d["label"]} : zones allouées illisibles ({getattr(e, "msg", e)})')
        return out
    finally:
        s.vc.remove_snapshot(snap, s.ctx.avance)


def alloc_after_pass(alloc: list, data: list, free: list, capacity: int) -> list:
    """Zones de la source qui portent des données après une passe inverse : les zones libérées sur la cible viennent
    d'y être remises à zéro (elles n'ont plus à l'être), les zones écrites s'y ajoutent. ZFS signale à chaque envoi
    incrémental tous les trous du volume : sans ce retrait, chaque passe remettrait à zéro les mêmes zones."""
    return transfer.merge(transfer.intersect(alloc, transfer.complement(transfer.merge(free), capacity)) + data)


def reverse_pass(s: Session, final: bool = False) -> dict:
    """Une passe de réplication inverse Proxmox → vSphere (source éteinte). La passe finale suit l'arrêt de la
    cible : après elle, les disques de la source contiennent toutes les écritures faites sur la cible."""
    m, vc, pve = s.m, s.vc, s.pve
    vm = s.vm()
    if vm.runtime.powerState != 'poweredOff':
        raise EngineError('réplication inverse refusée : la source est allumée')
    rv = m['repl'].setdefault('reverse', {'gen': 0})
    gen = rv['gen']
    nxt = gen + 1
    t0 = time.time()
    drop_target_snaps(s, nxt)                   # restes d'une passe coupée par un arrêt du service
    if gen:
        drop_target_snaps(s, gen - 1)
    snapshot_targets(s, nxt)
    stats = {'bytes': 0, 'zero': 0, 'disks': []}
    appliance = hotadd.self_vm(vc)
    src_disks = {str(d.key): d for d in vm.config.hardware.device if isinstance(d, vim.vm.device.VirtualDisk)}
    try:
        for t in m['target']['disks']:
            s.ctx.check()
            dl = _delta(s, t, gen, nxt)
            ext = dl['data']
            known = rv.setdefault('alloc', {})
            a = known.get(str(t['key']))
            if dl['free']:
                if a is None:
                    s.log(f'{t["label"]} : zones allouées de la source inconnues, zones libérées remises à zéro')
                ext = transfer.merge(ext + (transfer.intersect(dl['free'], a) if a is not None else dl['free']))
            if a is not None:
                known[str(t['key'])] = alloc_after_pass(a, dl['data'], dl['free'], t['capacity'])
            ext = [[o, min(ln, t['capacity'] - o)] for o, ln in ext if o < t['capacity']]
            d = src_disks[str(t['key'])]
            disk = {'key': d.key, 'label': d.deviceInfo.label, 'file': d.backing.fileName,
                    'datastore': d.backing.datastore, 'uuid': d.backing.uuid}
            if not ext:
                stats['disks'].append({'label': t['label'], 'bytes': 0})
                continue
            info = hotadd.attach(vc, appliance, disk, s.log, writable=True)
            try:
                res = transfer.pull(pve.host, _snap_device(s, t, nxt), ext, info['device'], progress=s.ctx.avance,
                                    cancel=s.ctx.cancel.is_set, compress=True)
            finally:
                hotadd.detach(vc, appliance, info, s.log)
            stats['bytes'] += res['bytes']
            stats['zero'] += res['zero']
            stats['disks'].append({'label': t['label'], **res})
            s.log(f'retour {t["label"]} : {res["bytes"] / 2**20:.1f} Mio en {res["seconds"]} s')
    except BaseException:
        drop_target_snaps(s, nxt)
        raise
    rv['gen'] = nxt
    rv['passes'] = rv.get('passes', 0) + 1
    rv['last'] = {**stats, 'seconds': round(time.time() - t0, 1), 'final': final}
    save(m, repl=m['repl'], last_sync=int(time.time()))
    drop_target_snaps(s, gen)                   # après l'enregistrement : la base de la passe suivante existe toujours
    return rv['last']


def reset_source_tracking(s: Session, vm):
    """Après des écritures hors de la VM (réplication inverse), le suivi CBT de la source repart d'un point connu :
    désactivation, réactivation, snapshot de référence ; les identifiants de changement relevés deviennent la base
    des passes suivantes (la cible est identique à la source à cet instant)."""
    vc = s.vc
    vc.wait(vm.ReconfigVM_Task(vim.vm.ConfigSpec(changeTrackingEnabled=False)), 'désactivation du CBT')
    vc.wait(vm.ReconfigVM_Task(vim.vm.ConfigSpec(changeTrackingEnabled=True)), 'activation du CBT')
    snap = vc.snapshot(vm, 'kigrate-base', False)
    try:
        ids = {str(d['key']): d['change_id'] for d in vc.snapshot_disks(snap)}
    finally:
        vc.remove_snapshot(snap, s.ctx.avance)
    s.m['repl']['disks'] = ids
    save(s.m, repl=s.m['repl'])


# ---------------------------------------------------------------------------------------------- verrous
def lock_source(s: Session, vm):
    vc = s.vc
    vc.set_nics_connected(vm, False)
    note = (vm.config.annotation or '')
    tag = f'[kigrate] migrée vers {s.dst["name"]} / VM {s.m["target"]["vmid"]} le {time.strftime("%Y-%m-%d %H:%M")}'
    if '[kigrate]' not in note:
        vc.set_annotation(vm, (note + '\n' + tag).strip())
    ok = vc.block_power_on(vm, LOCK_REASON.format(dst=s.dst['name'], vmid=s.m['target']['vmid']))
    s.step('source verrouillée', cartes='déconnectées', demarrage_refuse=ok)
    return ok


def unlock_source(s: Session, vm):
    vc = s.vc
    vc.allow_power_on(vm)
    vc.set_nics_connected(vm, True)
    note = '\n'.join(l for l in (vm.config.annotation or '').splitlines() if not l.startswith('[kigrate]'))
    vc.set_annotation(vm, note)


def lock_target(s: Session):
    vmid = s.m['target']['vmid']
    cfg = s.pve.vm_config(vmid)
    sets = {}
    for k, v in cfg.items():
        if re.fullmatch(r'net\d+', k) and 'link_down=1' not in v:
            sets[k] = v + ',link_down=1'
    if sets:
        if cfg.get('lock'):
            s.pve.unlock(vmid)      # déjà verrouillée : déverrouillée le temps de couper les liens
        s.pve.set_vm(vmid, **sets)
    s.pve.lock(vmid)


def unlock_target(s: Session):
    vmid = s.m['target']['vmid']
    s.pve.unlock(vmid)
    cfg = s.pve.vm_config(vmid)
    sets = {k: v.replace(',link_down=1', '') for k, v in cfg.items()
            if re.fullmatch(r'net\d+', k) and 'link_down=1' in v}
    if sets:
        s.pve.set_vm(vmid, **sets)


def assert_one_side(s: Session, starting: str):
    """Refuse de démarrer un côté si l'autre tourne."""
    vm = s.vm()
    if starting == 'target' and vm.runtime.powerState != 'poweredOff':
        raise EngineError(f'démarrage de la cible refusé : la source {vm.name} est {vm.runtime.powerState}')
    if starting == 'source' and s.m['target'].get('vmid'):
        st = s.pve.vm_status(s.m['target']['vmid'])
        if st.get('status') != 'stopped':
            raise EngineError(f'démarrage de la source refusé : la cible {s.m["target"]["vmid"]} est {st["status"]}')


# ---------------------------------------------------------------------------------------------- contrôles
def primary_ip(m: dict) -> str | None:
    ip = adresses.ipv4(m['options'].get('ip'))     # option illisible (version précédente) : adresse relevée
    if ip:
        return ip
    for n in adresses.reseau_invite(m['target'].get('network')):
        for a in n['ipv4']:
            return a['ip']
    return adresses.ipv4(m['target'].get('ip'))


def wanted_checks(s: Session) -> dict:
    o = s.opts.get('checks') or {}
    return {'rdp': bool(o.get('rdp')), 'https': o.get('https') or False, 'ssh': bool(o.get('ssh')),
            'tcp': [int(p) for p in o.get('tcp') or []]}


def run_checks(s: Session, transport, ip: str | None) -> list[dict]:
    if not ip:
        return [{'kind': 'ping', 'target': '-', 'ok': False, 'detail': 'adresse IP de la VM inconnue'}]
    res = checks.run_checks(transport, ip, wanted_checks(s))
    for r in res:
        s.step(f'contrôle {r["kind"]} {r["target"]}', ok=r['ok'], detail=r['detail'])
    return res


def wait_ping(transport, ip: str, timeout: int = 900) -> float | None:
    t0 = time.time()
    while time.time() - t0 < timeout:
        if transport.ping(ip).get('ok'):
            return time.time()
        time.sleep(1)
    return None


def boot_and_network(s: 'Session', vmid: int, tr, ip: str | None, windows: bool) -> float | None:
    """Attend que la VM cible démarrée réponde au ping. Windows : la carte réseau Proxmox est un nouveau
    périphérique pour l'invité (adresse automatique 169.254.x tant que la configuration de la source n'y est pas
    reportée) ; l'agent invité applique d'abord cette configuration, puis le ping est attendu. Attendre le ping en
    premier ferait patienter toute la durée de boot_timeout avant d'appliquer le réseau."""
    timeout = int(s.opts.get('boot_timeout', 900))
    if not windows:
        return wait_ping(tr, ip, timeout=timeout) if ip else None
    t0 = time.time()
    try:
        guest.wait_agent(s.pve, vmid, 600)
        s.step('agent invité', journal=guest.windows_apply_network(s.pve, vmid)[-600:])
    except (guest.GuestError, proxmox.PveError) as e:
        s.step('agent invité indisponible', erreur=str(e))
    if not ip:
        return None
    return wait_ping(tr, ip, timeout=max(60, timeout - int(time.time() - t0)))


# ---------------------------------------------------------------------------------------------- préparation
def prepare(s: Session) -> dict:
    vm = s.vm()
    if vm.runtime.powerState != 'poweredOn':
        raise EngineError('préparation : la VM source doit être allumée (VMware Tools)')
    user, pw = guest_creds(s.m, s.plan)
    if not user or not pw:
        raise EngineError('compte invité absent du plan (préparation de l\'invité)')
    t = s.m['target']
    t.pop('prepared', None)          # la relance retire d'abord l'ancienne préparation : un échec ne laisse pas « préparée »
    save(s.m, target=t)
    res = guest.prepare_source(s.vc, vm, user, pw, s.log)
    net = []
    if res.get('os') == 'windows':
        if not isinstance(res.get('reseau'), list):
            raise EngineError('préparation Windows : relevé du réseau absent du journal')
        net = [{'name': n['name'], 'mac': n['mac'].replace('-', ':').lower(), 'dhcp': n['dhcp'],
                'ipv4': n['ipv4'], 'gateway': n.get('gateway'), 'dns': n.get('dns')} for n in res['reseau']]
    else:
        for n in vm.guest.net or []:
            ips = [{'ip': a.ipAddress, 'prefix': a.prefixLength} for a in (n.ipConfig.ipAddress if n.ipConfig else [])
                   if ':' not in a.ipAddress]
            net.append({'mac': (n.macAddress or '').lower(), 'ipv4': ips})
        # passerelle par défaut : portée par la carte de la route (device), sinon par celle dont le réseau la contient
        gw, dev = None, None
        for st in (vm.guest.ipStack or []):
            for r in (st.ipRouteConfig.ipRoute if st.ipRouteConfig else []):
                if r.network == '0.0.0.0' and r.prefixLength == 0 and r.gateway and r.gateway.ipAddress:
                    gw, dev = r.gateway.ipAddress, r.gateway.device
        for n in net:
            n['gateway'] = None
        net, gw = adresses.reseau_invite(net), adresses.ipv4(gw)
        if gw:
            idx = int(dev) if dev is not None and str(dev).isdigit() and int(dev) < len(net) else None
            if idx is None:
                g = ipaddress.ip_address(gw)
                idx = next((i for i, n in enumerate(net) for a in n['ipv4']
                            if g in ipaddress.ip_network(f'{a["ip"]}/{a["prefix"]}', strict=False)), None)
            if idx is not None:
                net[idx]['gateway'] = gw
    net = adresses.reseau_invite(net)
    t['network'] = net
    t['prepared'], t['preparation'] = int(time.time()), guest.PREPARATION
    t['os'] = res.get('os')
    if 'reseau' in res:
        res['reseau'] = net
    save(s.m, target=t)
    s.step('invité préparé', os=res.get('os'), reseau=net)
    return res


# ---------------------------------------------------------------------------------------------- test
def _test_names(m: dict) -> tuple[str, str]:
    n = int(m['target']['vmid'])
    return f'kgt{n}'[:15], f'kigrate-t{n}'


def probe_address(m: dict) -> tuple[str, str] | None:
    """Adresse de sonde dans le réseau isolé : la passerelle de la VM (absente du réseau de test), sinon la
    dernière adresse du sous-réseau ; renvoie (adresse/préfixe, IP de la VM)."""
    for n in adresses.reseau_invite(m['target'].get('network')):
        for a in n['ipv4']:
            net = ipaddress.ip_interface(f'{a["ip"]}/{a["prefix"]}').network
            gw = n.get('gateway')
            if gw and ipaddress.ip_address(gw) in net and gw != a['ip']:
                return f'{gw}/{a["prefix"]}', a['ip']
            last = net.broadcast_address - 1
            if str(last) == a['ip']:
                last -= 1
            return f'{last}/{a["prefix"]}', a['ip']
    return None


def _preparation_actuelle(m: dict):
    t = m['target']
    if t.get('prepared') and t.get('os') == 'windows' and t.get('preparation') != guest.PREPARATION:
        raise EngineError('VM Windows préparée par une version précédente de kigrate : relancer « Préparer l\'invité »')


def test_start(s: Session) -> dict:
    m, pve = s.m, s.pve
    if m['state'] not in ('synchro', 'retour'):
        raise EngineError(f'test impossible dans l\'état {m["state"]}')
    _preparation_actuelle(m)
    if s.opts.get('sync_before_test', True):
        s.step('passe de réplication avant le test', **forward_pass(s))
    tid = pve.next_vmid()
    bridge, ns = _test_names(m)
    src_cfg = s.vc.vm_config(s.vm())
    c = build_target_config(s, src_cfg, tid, test=True, bridge=bridge)
    c['tags'] = 'kigrate;kigrate-test'
    if m['target']['firmware'] == 'efi':
        c['efidisk0'] = f'{m["target"]["disks"][0]["storage"]}:1,efitype=4m,pre-enrolled-keys=' \
                        f'{1 if src_cfg["secure_boot"] else 0}'
    probe = probe_address(m)
    if not probe:
        raise EngineError('adresse IP de la VM inconnue : préparer l\'invité avant le test')
    leases = [(n['mac'], a['ip'], int(a['prefix'])) for n in adresses.reseau_invite(m['target'].get('network'))
              if n.get('mac') for a in n['ipv4'][:1]]
    pve.isolated_network(bridge, ns, probe[0], leases)
    s.step('réseau isolé', pont=bridge, sonde=probe[0], dhcp=[f'{x[0]} → {x[1]}' for x in leases])
    pve.create_vm(tid, **c)
    sets = {}
    for i, t in enumerate(m['target']['disks']):
        vol = f'vm-{tid}-disk-{i + 1}'
        pve.clone_volume(t['storage'], t['volname'], f'kgt{tid}', vol)
        sets[t['slot']] = f'{t["storage"]}:{vol},discard=on' + (',iothread=1,ssd=1' if t['slot'].startswith('scsi')
                                                                else ',ssd=1')
    sets['boot'] = f'order={m["target"]["disks"][0]["slot"]}'
    pve.set_vm(tid, **sets)
    s.step('VM de test créée sur des clones des disques répliqués', vmid=tid)
    test = {'vmid': tid, 'bridge': bridge, 'netns': ns, 'probe': probe[0], 'started': int(time.time())}
    m['target']['test'] = test
    save(m, state='test', target=m['target'])
    t_on = time.time()
    pve.start(tid)
    tr = checks.Isolated(pve.host, ns)
    up = boot_and_network(s, tid, tr, probe[1], m['target'].get('os') == 'windows')
    s.step('VM de test démarrée', ping_s=round(up - t_on, 1) if up else None)
    res = run_checks(s, tr, probe[1])
    test['checks'] = res
    save(m, target=m['target'])
    ok = all(r['ok'] for r in res)
    report(m, 'test', ok, {'steps': s.steps, 'checks': res, 'vmid': tid})
    return {'ok': ok, 'checks': res, 'vmid': tid}


def test_cancel(s: Session) -> dict:
    m, pve = s.m, s.pve
    test = m['target'].get('test')
    if m['state'] != 'test' or not test:
        raise EngineError('aucun test en cours')
    tid = int(test['vmid'])
    if pve.vm_exists(tid):
        st = pve.vm_status(tid)
        if st.get('status') != 'stopped':
            pve.stop(tid)
        pve.destroy(tid)
    for t in m['target']['disks']:
        pve.drop_clone_base(t['storage'], t['volname'], f'kgt{tid}')
    pve.drop_isolated_network(test['bridge'], test['netns'])
    # contrôle « sans trace » : aucune VM, aucun volume, aucun pont, aucun espace de noms de test
    left = []
    if pve.vm_exists(tid):
        left.append(f'VM {tid}')
    for t in m['target']['disks']:
        if any(x.startswith(f'kgt{tid}') for x in pve.list_snapshots(t['storage'], t['volname'])):
            left.append(f'instantané kgt{tid} de {t["volname"]}')
    for stg in sorted({t['storage'] for t in m['target']['disks']}):
        vols = pve.ssh(f'pvesm list {shlex.quote(stg)} --vmid {tid} | tail -n +2 || true').strip()
        if vols:
            left.append(f'volumes {vols}')
    net = pve.ssh(f'ip link show {test["bridge"]} >/dev/null 2>&1 && echo pont; '
                  f'ip link show {proxmox._veth(test["netns"])} >/dev/null 2>&1 && echo veth; '
                  f'ip netns list | grep -w {test["netns"]} || true').strip()
    if net:
        left.append(net)
    macs = [n['mac'] for n in m['target'].get('network', []) if re.fullmatch(r'[0-9a-f:]{17}', n.get('mac') or '')]
    if macs and pve.ssh('pgrep -f ' + shlex.quote('node_agent.py dhc[p] kgp0 .*(' + '|'.join(macs) + ')')
                        + ' >/dev/null && echo dhcp || true').strip():
        left.append('serveur DHCP de test')
    m['target'].pop('test', None)
    save(m, state='synchro', target=m['target'])
    s.step('test annulé', restes=left)
    report(m, 'annulation-test', not left, {'steps': s.steps, 'traces': left})
    if left:
        raise EngineError(f'annulation incomplète : {left}')
    return {'ok': True, 'traces': []}


# ---------------------------------------------------------------------------------------------- bascule
def run_hook(s: Session, phase: str, ip: str | None):
    for h in (s.opts.get('hooks') or {}).get(phase, []):
        if h.get('where', 'appliance') == 'appliance':
            env = {'KIGRATE_VM': s.m['name'], 'KIGRATE_IP': ip or '', 'KIGRATE_PHASE': phase,
                   'KIGRATE_VMID': str(s.m['target'].get('vmid', '')), 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'}
            p = subprocess.run(['/bin/sh', '-c', h['cmd']], capture_output=True, text=True, env=env,
                               timeout=int(h.get('timeout', 600)))
            s.step(f'script {phase}', cmd=h['cmd'], code=p.returncode, sortie=(p.stdout + p.stderr)[-400:])
            if p.returncode != 0 and not h.get('continue_on_error'):
                raise EngineError(f'script {phase} en échec ({p.returncode})')
        elif h['where'] == 'guest' and phase.startswith('post') and s.m['target'].get('vmid'):
            argv = ['powershell.exe', '-NoProfile', '-Command', h['cmd']] if s.m['target'].get('os') == 'windows' \
                else ['/bin/sh', '-c', h['cmd']]
            r = s.pve.agent_exec(s.m['target']['vmid'], argv, timeout=int(h.get('timeout', 600)))
            s.step(f'script {phase} dans l\'invité', cmd=h['cmd'], code=r['exitcode'],
                   sortie=(r['out'] + r['err'])[-400:])
            if r['exitcode'] != 0 and not h.get('continue_on_error'):
                raise EngineError(f'script {phase} dans l\'invité en échec ({r["exitcode"]})')


def _repere(m: dict, op: str, etape: str, t_down: float, **k):
    """Opération qui arrête une VM, notée AVANT de le faire puis à chaque étape : si le service s'arrête, la reprise
    (recover) sait jusqu'où elle est allée."""
    m['repl']['pending'] = {'op': op, 'etape': etape, 't_down': int(t_down), **k}
    save(m, repl=m['repl'])


def _revenir_source(s: Session, vm):
    """La cible n'a pas démarré : la source, seule à jour, redémarre. Le repère n'est retiré qu'à la fin."""
    m, vc, pve = s.m, s.vc, s.pve
    try:
        tourne = pve.vm_status(m['target']['vmid']).get('status') == 'running'
    except Exception as e:  # noqa: BLE001 - nœud injoignable : kigrate n'a jamais démarré cette cible, verrouillée
        s.log(f'état de la cible illisible : {e}')
        tourne = False
    if tourne:
        raise EngineError(f'cible {m["target"]["vmid"]} allumée hors de kigrate : source non démarrée. Éteindre la cible dans '
                          'Proxmox, puis « Reprendre l\'opération »')
    try:
        lock_target(s)
    except Exception as e:  # noqa: BLE001
        s.log(f'verrou de la cible : {e}')
    try:
        drop_target_snaps(s, 0)
    except Exception as e:  # noqa: BLE001 - instantané pas encore pris
        s.log(f'instantané de génération 0 : {e}')
    unlock_source(s, vm)
    if vm.runtime.powerState != 'poweredOn':
        vc.power_on(vm)
    m['repl'].pop('reverse', None)
    m['repl'].pop('pending', None)
    save(m, repl=m['repl'])


def cutover(s: Session) -> dict:
    m, vc, pve = s.m, s.vc, s.pve
    if m['state'] not in ('synchro', 'retour'):
        raise EngineError(f'bascule impossible dans l\'état {m["state"]}')
    if not m['target'].get('prepared'):
        raise EngineError('invité non préparé : lancer la préparation')
    _preparation_actuelle(m)
    vmid = m['target']['vmid']
    vm = s.vm()
    ip = primary_ip(m)
    run_hook(s, 'pre', ip)
    if vm.runtime.powerState == 'poweredOn':
        s.step('passe de réplication à chaud', **forward_pass(s))
    t_down = time.time()
    started = False
    _repere(m, 'cutover', 'arret', t_down)
    try:
        if vm.runtime.powerState == 'poweredOn':
            dt = vc.shutdown_guest(vm, timeout=int(s.opts.get('shutdown_timeout', 600)),
                                   force=bool(s.opts.get('force_poweroff')), log=s.log)
            s.step('source arrêtée proprement', secondes=round(dt, 1))
        lock_source(s, vm)
        fin = forward_pass(s, final=True)
        s.step('passe finale (source éteinte)', **fin)
        assert_one_side(s, 'target')
        m['repl']['reverse'] = {'gen': 0}
        drop_target_snaps(s, 0)
        snapshot_targets(s, 0)
        unlock_target(s)
        if s.opts.get('target_onboot'):
            pve.set_vm(vmid, onboot=1)
        # dernier démarrage connu de la cible : la reprise saura si celui-ci a eu lieu, même si la cible est éteinte depuis
        _repere(m, 'cutover', 'demarrage', t_down, demarrage=pve.dernier_demarrage(vmid)[0])
        t_start = time.time()
        started = True
        pve.start(vmid)
    except Exception as e:
        if started:
            raise
        # échec avant le démarrage de la cible : la source reste la seule à jour, elle redémarre
        s.log(f'bascule interrompue avant le démarrage de la cible ({e}) : retour à la source')
        _revenir_source(s, vm)
        s.step('source redémarrée après l\'échec de la bascule', arret_s=round(time.time() - t_down, 1))
        report(m, 'bascule', False, {'steps': s.steps, 'error': str(e)})
        raise
    s.step('cible démarrée', vmid=vmid)
    m['repl'].pop('pending', None)
    save(m, state='basculee', repl=m['repl'])
    # zones allouées de la source, relevées après le démarrage de la cible (hors de la durée d'arrêt) et avant toute
    # écriture de la réplication inverse, qui invalide le suivi CBT : les zones libérées sur la cible ne sont remises
    # à zéro sur la source que là où elle avait des données, sans gonfler ses disques fins
    m['repl']['reverse']['alloc'] = source_allocation(s, vm)
    save(m, repl=m['repl'])
    tr = checks.Direct()
    up = boot_and_network(s, vmid, tr, ip, m['target'].get('os') == 'windows')
    res = run_checks(s, tr, ip)
    t_ok = time.time()
    run_hook(s, 'post', ip)
    metrics = m['metrics']
    cut = {'arret_s': round((up or t_ok) - t_down, 1), 'service_s': round(t_ok - t_down, 1),
           'passe_finale_s': fin['seconds'], 'passe_finale_octets': fin['bytes'],
           'demarrage_ping_s': round(up - t_start, 1) if up else None, 'quand': int(t_down)}
    metrics.setdefault('bascules', []).append(cut)
    save(m, metrics=metrics)
    ok = bool(up) and all(r['ok'] for r in res)
    s.step('bascule terminée', **cut)
    report(m, 'bascule', ok, {'steps': s.steps, 'checks': res, 'downtime': cut})
    return {'ok': ok, 'downtime': cut, 'checks': res}


def _retour_inacheve(s: Session) -> str:
    """Annulation arrêtée avant la fin de la copie de retour : les données à jour sont sur la cible. Aucune VM n'est démarrée ;
    la bascule reste en vigueur et l'annulation peut être relancée. Rend ce que l'opérateur doit faire."""
    m = s.m
    # relu dans la base : la passe interrompue a pu modifier la copie en mémoire (zones allouées de la source)
    m['repl'] = migration(m['id'])['repl']
    m['repl'].pop('pending', None)
    save(m, repl=m['repl'])
    try:
        tourne = s.pve.vm_status(m['target']['vmid']).get('status') == 'running'
    except Exception:  # noqa: BLE001 - nœud injoignable
        tourne = False
    if tourne:
        return 'La cible est restée en service : rien n\'est perdu, relancer « Annuler la bascule ».'
    return (f'Les données à jour sont sur la cible (VM {m["target"]["vmid"]}), arrêtée : ne pas démarrer la source, dont la '
            'copie n\'est pas finie. Relancer « Annuler la bascule », qui termine la copie puis démarre la source.')


def rollback(s: Session) -> dict:
    """Annuler la bascule : les écritures faites sur la cible sont reportées sur la source, puis la source
    redémarre ; la cible est éteinte et verrouillée."""
    m, vc, pve = s.m, s.vc, s.pve
    if m['state'] != 'basculee':
        raise EngineError(f'annulation de bascule impossible dans l\'état {m["state"]}')
    vmid = m['target']['vmid']
    ip = primary_ip(m)
    st = pve.vm_status(vmid)
    if st.get('status') == 'running':
        s.step('passe de retour à chaud', **reverse_pass(s))
    t_down = time.time()
    _repere(m, 'rollback', 'retour', t_down)
    try:
        if pve.vm_status(vmid).get('status') == 'running':
            pve.shutdown(vmid, timeout=int(s.opts.get('shutdown_timeout', 600)),
                         force=bool(s.opts.get('force_poweroff')))
        s.step('cible arrêtée', secondes=round(time.time() - t_down, 1))
        if pve.vm_status(vmid).get('status') != 'stopped':
            raise EngineError('la cible ne s\'est pas arrêtée')
        lock_target(s)
        fin = reverse_pass(s, final=True)
    except jobs.Cancelled:
        s.log(_retour_inacheve(s))
        raise
    except Exception as e:
        raise EngineError(f'{e}. {_retour_inacheve(s)}') from e
    s.step('passe de retour finale (cible éteinte)', **fin)
    gen = m['repl'].pop('reverse')['gen']
    _repere(m, 'rollback', 'source', t_down, gen=gen)        # la source est à jour : elle peut démarrer
    drop_target_snaps(s, gen)
    vm = s.vm()
    reset_source_tracking(s, vm)
    unlock_source(s, vm)
    assert_one_side(s, 'source')
    t_start = time.time()
    vc.power_on(vm)
    s.step('source redémarrée')
    m['repl'].pop('pending', None)
    save(m, state='retour', repl=m['repl'])
    tr = checks.Direct()
    up = wait_ping(tr, ip, timeout=int(s.opts.get('boot_timeout', 900))) if ip else None
    res = run_checks(s, tr, ip)
    t_ok = time.time()
    cut = {'arret_s': round((up or t_ok) - t_down, 1), 'service_s': round(t_ok - t_down, 1),
           'retour_final_s': fin['seconds'], 'retour_final_octets': fin['bytes'],
           'demarrage_ping_s': round(up - t_start, 1) if up else None, 'quand': int(t_down)}
    m['metrics'].setdefault('retours', []).append(cut)
    save(m, metrics=m['metrics'])
    ok = bool(up) and all(r['ok'] for r in res)
    s.step('bascule annulée', **cut)
    report(m, 'annulation-bascule', ok, {'steps': s.steps, 'checks': res, 'downtime': cut})
    return {'ok': ok, 'downtime': cut, 'checks': res}


def confirm_return(s: Session) -> dict:
    if s.m['state'] != 'retour':
        raise EngineError('aucun retour à confirmer')
    save(s.m, state='synchro')
    s.step('retour confirmé : réplication vers la cible reprise')
    report(s.m, 'confirmation-retour', True, {'steps': s.steps})
    return {'ok': True}


def confirm(s: Session) -> dict:
    """Confirmer la migration : fin de la réplication inverse ; la source reste éteinte, verrouillée et renommée
    (ou est supprimée si le plan le demande)."""
    m, vc, pve = s.m, s.vc, s.pve
    if m['state'] != 'basculee':
        raise EngineError(f'confirmation impossible dans l\'état {m["state"]}')
    rv = m['repl'].get('reverse')
    if rv:
        drop_target_snaps(s, rv['gen'])
    m['repl'].pop('reverse', None)
    vm = s.vm()
    after = s.opts.get('source_after', 'keep')
    if after == 'delete':
        vc.wait(vm.Destroy_Task(), 'suppression de la source')
        s.step('source supprimée')
    else:
        if not vm.name.endswith('-migree'):
            vc.wait(vm.Rename_Task(vm.name + '-migree'), 'renommage de la source')
        s.step('source conservée éteinte, verrouillée et renommée', nom=vm.name)
    tags = pve.vm_config(m['target']['vmid']).get('tags', '')
    if 'kigrate-migree' not in tags:
        pve.set_vm(m['target']['vmid'], tags=(tags + ';kigrate-migree').strip(';'))
    save(m, state='migree', repl=m['repl'])
    report(m, 'confirmation', True, {'steps': s.steps})
    return {'ok': True}


# ---------------------------------------------------------------------------------------------- sessions
def _wrap(fn):
    def run(ctx: jobs.Ctx):
        mid = ctx.params['migration']
        with lock_for(mid):
            m = migration(mid)
            if m['repl'].get('pending') and fn is not recover:
                # bascule ou annulation interrompue : seule la reprise peut s'exécuter (une passe de réplication
                # écraserait une cible peut-être déjà démarrée)
                raise EngineError(f'opération {m["repl"]["pending"]["op"]} interrompue : « Reprendre l\'opération » d\'abord')
            s = Session(m, ctx)
            try:
                r = fn(s)
                save(m, error=None)
                return r
            except Exception as e:
                save(m, error=jobs.propre(e)[:1000])
                report(m, fn.__name__, False, {'steps': s.steps, 'error': jobs.propre(e)})
                raise
            finally:
                s.close()
    return run


def _sync(s: Session):
    st = s.m['state']
    if st in ('inventoriee', 'synchro', 'retour'):
        r = forward_pass(s)
        if st == 'inventoriee':
            save(s.m, state='synchro')
        return r
    if st == 'basculee':
        return reverse_pass(s)
    raise EngineError(f'aucune réplication dans l\'état {st}')


# ---------------------------------------------------------------------------------------------- vMotion entre vCenter
def _dst_network(dvc: vsphere.Conn, ref: str, host) -> dict:
    """Réseau du vCenter de destination désigné par la correspondance (moid ou nom), vu par l'hôte de destination."""
    for n in host.network:
        if n._moId == ref or n.name == ref:
            if isinstance(n, vim.dvs.DistributedVirtualPortgroup):
                return {'name': n.name, 'ref': n._moId, 'dvs_uuid': n.config.distributedVirtualSwitch.uuid,
                        'portgroup_key': n.key}
            return {'name': n.name, 'ref': n._moId}
    raise EngineError(f'réseau {ref} absent de l\'hôte de destination {host.name}')


def _ping_watch(ip: str, stop: threading.Event, out: dict):
    """Ping toutes les 0,5 s pendant le vMotion : plus longue interruption observée."""
    lost_since, worst, sent, lost = None, 0.0, 0, 0
    while not stop.is_set():
        t = time.time()
        ok = subprocess.run(['ping', '-c', '1', '-W', '1', ip], capture_output=True).returncode == 0
        sent += 1
        if ok:
            if lost_since is not None:
                worst = max(worst, t - lost_since)
                lost_since = None
        else:
            lost += 1
            lost_since = lost_since or t
        stop.wait(max(0.0, 0.5 - (time.time() - t)))
    if lost_since is not None:
        worst = max(worst, time.time() - lost_since)
    out.update({'pings': sent, 'perdus': lost, 'interruption_max_s': round(worst, 1)})


def vmotion(s: Session) -> dict:
    """Migration à chaud vers un autre vCenter (Advanced Cross vCenter vMotion) : placement et réseaux donnés par les
    correspondances (dossier, pool de ressources, datastore, groupes de ports) ou les options du plan."""
    m = s.m
    if s.dst['kind'] != 'vsphere':
        raise EngineError('vMotion : la destination doit être un vCenter')
    if m['state'] not in ('inventoriee', 'synchro'):
        raise EngineError(f'vMotion impossible dans l\'état {m["state"]}')
    vm = s.vm()
    src, dst = s.src['id'], s.dst['id']
    o = s.opts
    dvc = vsphere.Conn(s.dst)
    try:
        dst_pwd = db.read_secret(f'endpoint-{dst}')
        # une seule lecture : l'empreinte SHA-1 donnée au vCenter source, qui présente le mot de passe de la destination,
        # est celle du certificat comparé à l'empreinte épinglée
        vue, pem = vsphere.fetch_thumbprint(s.dst['host'])
        if vue != s.dst['thumbprint'].upper():
            raise EngineError('empreinte du certificat du vCenter de destination changée')
        sha1 = vsphere.fmt_fp(hashlib.sha1(ssl.PEM_cert_to_DER_cert(pem)).hexdigest())
        fm = mapping('folder', src, dst, vm.parent._moId) if vm.parent else None
        rm = mapping('rpool', src, dst, vm.resourcePool._moId) if vm.resourcePool else None
        ds_name = vm.datastore[0].name if vm.datastore else None
        dm = mapping('datastore', src, dst, ds_name) if ds_name else None
        pool = dvc.by_moid(vim.ResourcePool, (rm or {}).get('dst_ref') or o.get('target_pool') or '') \
            if ((rm or {}).get('dst_ref') or o.get('target_pool')) else None
        hosts = [h for h in dvc.view(vim.HostSystem) if h.runtime.connectionState == 'connected'
                 and not h.runtime.inMaintenanceMode]
        if o.get('target_host'):
            hosts = [h for h in hosts if h._moId == o['target_host'] or h.name == o['target_host']]
        if pool:
            hosts = [h for h in hosts if h.parent == pool.owner] or hosts
        if not hosts:
            raise EngineError('aucun hôte de destination connecté')
        host = hosts[0]
        if not pool:
            pool = host.parent.resourcePool
        want_ds = (dm or {}).get('dst_ref') or o.get('target_datastore')
        ds = next((d for d in host.datastore if want_ds and (d._moId == want_ds or d.name == want_ds)), None)
        if not ds:
            ds = max((d for d in host.datastore if d.summary.accessible), key=lambda d: d.summary.freeSpace)
        folder_ref = (fm or {}).get('dst_ref') or o.get('target_folder')
        if not folder_ref:
            p = host
            while not isinstance(p, vim.Datacenter):
                p = p.parent
            folder_ref = p.vmFolder._moId
        nets = []
        for d in s.vc.nics(vm):
            name = getattr(d.backing, 'deviceName', None)
            if isinstance(d.backing, vim.vm.device.VirtualEthernetCard.DistributedVirtualPortBackingInfo):
                pg = s.vc.by_moid(vim.dvs.DistributedVirtualPortgroup, d.backing.port.portgroupKey) \
                    if d.backing.port.portgroupKey.startswith('dvportgroup-') else None
                name = pg.name if pg else d.backing.port.portgroupKey
            nm = mapping('network', src, dst, name)
            nets.append(_dst_network(dvc, (nm or {}).get('dst_ref') or name, host))
        dinfo = {**s.dst, 'instance_uuid': dvc.content.about.instanceUuid}
        ds_name = ds.name   # lu avant la fermeture de la connexion de destination (objet inutilisable après)
        s.step('placement sur la destination', hote=host.name, pool=pool.name, datastore=ds_name,
               dossier=folder_ref, reseaux=[n['name'] for n in nets])
    finally:
        dvc.close()
    ip = primary_ip(m) or (adresses.ipv4(vm.guest.ipAddress) if vm.guest else None)
    if not ip:
        s.log('aucune adresse IPv4 connue : coupure et contrôles non mesurés')
    stop, watch = threading.Event(), {}
    th = threading.Thread(target=_ping_watch, args=(ip, stop, watch), daemon=True) if ip else None
    if th:
        th.start()
    t0 = time.time()
    try:
        s.vc.relocate_cross_vc(vm, dinfo, dst_pwd, sha1, host._moId, pool._moId, ds._moId, folder_ref, nets,
                               log=s.log, progress=lambda p: s.ctx.progress(min(0.99, p)))
    finally:
        stop.set()
        if th:
            th.join(timeout=5)
    dur = round(time.time() - t0, 1)
    s.step('vMotion terminé', secondes=dur, **watch)
    dvc = vsphere.Conn(s.dst)
    try:
        new = dvc.vm_by_uuid(m['src_uuid'])
        target = {'vcenter': s.dst['name'], 'moid': new._moId, 'host': new.runtime.host.name,
                  'datastore': ds_name, 'power': new.runtime.powerState}
    finally:
        dvc.close()
    res = run_checks(s, checks.Direct(), ip) if ip else []
    ok = all(c['ok'] for c in res)
    metrics = m['metrics'] if isinstance(m['metrics'], dict) else json.loads(m['metrics'] or '{}')
    entry = {'vmotion_s': dur, 'interruption_s': watch.get('interruption_max_s'), 'quand': int(time.time())}
    metrics.setdefault('vmotions', []).append(entry)
    save(m, state='migree', target={**(m['target'] if isinstance(m['target'], dict) else {}), **target},
         metrics=metrics)
    report(m, 'vmotion', ok, {'steps': s.steps, 'checks': res, 'downtime': entry})
    return {'ok': ok, 'downtime': entry, 'checks': res}


def _a_demarre(pve, vmid: int, avant: str) -> bool:
    """La cible a-t-elle démarré depuis le repère ? Un démarrage en échec ne compte pas ; un résultat inconnu, si."""
    upid, resultat = pve.dernier_demarrage(vmid)
    return bool(upid) and upid != avant and (not resultat or resultat.startswith(('OK', 'WARNINGS', 'running', 'unexpected', 'interrupted')))


def _attendre_arret_demande(s: Session, vm, t_down: float):
    """L'arrêt de la source était peut-être déjà demandé à l'invité : il va au bout avant qu'elle soit redémarrée, sinon elle
    s'éteindrait juste après la reprise."""
    fin = t_down + int(s.opts.get('shutdown_timeout', 600))
    while vm.runtime.powerState == 'poweredOn' and time.time() < fin:
        s.ctx.check()
        time.sleep(5)


def recover(s: Session) -> dict:
    """Reprise d'une bascule ou d'une annulation de bascule interrompue par un arrêt du service (panne de l'hôte de
    l'appliance, redémarrage) : l'étape notée et l'état réel des deux VM décident. Bascule : cible démarrée, elle est menée à
    son terme ; cible jamais démarrée, la source, seule à jour, redémarre. Annulation : copie de retour finie, la source
    démarre ; pas finie, rien n'est démarré et l'annulation se relance. Dans le doute, rien n'est démarré, le repère reste et
    le message dit quoi faire. Jamais une VM allumée des deux côtés."""
    m, vc, pve = s.m, s.vc, s.pve
    p = m['repl'].get('pending')
    if not p:
        raise EngineError('aucune opération interrompue à reprendre')
    vmid = m['target']['vmid']
    vm = s.vm()
    ip = primary_ip(m)
    etape = p.get('etape') or {'cutover': 'demarrage', 'rollback': 'source'}.get(p['op'])     # repère d'avant la 0.5.2
    s.step('opération interrompue trouvée', operation=p['op'], etape=etape,
           depuis=time.strftime('%H:%M:%S', time.localtime(p['t_down'])))
    if p['op'] == 'cutover':
        tourne = pve.vm_status(vmid).get('status') == 'running'
        if tourne and etape == 'demarrage':
            assert_one_side(s, 'target')
            m['repl'].pop('pending', None)
            save(m, state='basculee', repl=m['repl'])
            s.step('cible démarrée avant l\'interruption : bascule menée à son terme', vmid=vmid)
            m['repl'].setdefault('reverse', {'gen': 0})['alloc'] = source_allocation(s, vm)
            save(m, repl=m['repl'])
            kind = 'bascule'
        else:
            if etape == 'demarrage' and 'demarrage' in p and _a_demarre(pve, vmid, p['demarrage']):
                raise EngineError(f'la cible (VM {vmid}) a démarré puis s\'est arrêtée : elle peut porter des données plus récentes '
                                  'que la source. Rien n\'est démarré. Démarrer la cible dans Proxmox, puis « Reprendre '
                                  'l\'opération » : la bascule est menée à son terme (elle peut ensuite être annulée)')
            if etape == 'arret' and not tourne:
                _attendre_arret_demande(s, vm, p['t_down'])
            _revenir_source(s, vm)
            s.step('cible jamais démarrée : la source redémarre')
            kind = 'annulation-bascule'
    elif p['op'] == 'rollback' and etape == 'retour':
        raise EngineError(f'annulation de bascule interrompue avant la fin de la copie de retour. {_retour_inacheve(s)}')
    elif p['op'] == 'rollback':
        if vm.runtime.powerState != 'poweredOn':
            assert_one_side(s, 'source')
            if p.get('gen') is not None:
                drop_target_snaps(s, p['gen'])
            reset_source_tracking(s, vm)
            unlock_source(s, vm)
            assert_one_side(s, 'source')
            vc.power_on(vm)
        m['repl'].pop('pending', None)
        save(m, state='retour', repl=m['repl'])
        s.step('annulation de bascule menée à son terme : source démarrée')
        kind = 'annulation-bascule'
    else:
        raise EngineError(f'opération interrompue inconnue : {p["op"]}')
    tr = checks.Direct()
    if m['state'] == 'basculee':
        up = boot_and_network(s, vmid, tr, ip, m['target'].get('os') == 'windows')
    else:
        up = wait_ping(tr, ip, timeout=int(s.opts.get('boot_timeout', 900))) if ip else None
    res = run_checks(s, tr, ip)
    ok = bool(up) and all(r['ok'] for r in res)
    report(m, kind, ok, {'steps': s.steps, 'checks': res, 'reprise': True,
                         'downtime': {'arret_s': round((up or time.time()) - p['t_down'], 1), 'quand': p['t_down']}})
    return {'ok': ok, 'checks': res}


def resume_interrupted(actor: str = 'kigrate') -> list[str]:
    """Au démarrage du service : une reprise par migration dont une bascule ou une annulation a été interrompue."""
    out = []
    for r in db.q('SELECT id, repl FROM migration'):
        if (json.loads(r['repl'] or '{}') or {}).get('pending') and not db.one(
                "SELECT id FROM session WHERE target=? AND kind='mig-recover' AND state='en attente'", (r['id'],)):
            out.append(submit('recover', r['id'], actor))
    return out


OPS = {'sync': _sync, 'prepare': prepare, 'test': test_start, 'test-cancel': test_cancel, 'cutover': cutover,
       'rollback': rollback, 'confirm-return': confirm_return, 'confirm': confirm, 'vmotion': vmotion,
       'recover': recover}
for _k, _f in OPS.items():
    jobs.register('mig-' + _k)(_wrap(_f))


def submit(op: str, mid: str, actor: str, plan_session: str | None = None) -> str:
    m = migration(mid)
    if op not in OPS:
        raise EngineError(f'opération inconnue {op}')
    if op in cycle.OPERATIONS and not m['repl'].get('pending') and not cycle.permis(op, m['state']):
        raise EngineError(str(cycle.CycleError(f'{op} impossible dans l\'état {m["state"]}')))
    return jobs.submit('mig-' + op, mid, m['name'], actor,
                       {'migration': mid, **({'plan_session': plan_session} if plan_session else {})})
