"""Inventaire des plateformes pour l'assistant (réseaux, dossiers, pools de ressources, stockages, VM) et
recréation sur la cible des équivalents choisis (« créer l'équivalent sur la cible »).

Équivalences retenues :
  réseau vSphere (groupe de ports, VLAN)  → Proxmox : VNet SDN d'une zone VLAN « kigrate » sur un pont
                                            « VLAN aware » (VLAN conservé) ; vSphere : groupe de ports de même
                                            VLAN sur le vSwitch choisi
  dossier de VM                           → Proxmox : pool (chemin du dossier) ; vSphere : dossier
  pool de ressources (réservations,       → Proxmox : étiquette « rp-<nom> » (ou pool) et parts CPU de la VM ;
  limites, parts)                           vSphere : pool de ressources de mêmes réservations, limites et parts
  datastore                               → Proxmox : stockage ZFS (zfspool) ou LVM-thin créé sur un disque libre
                                            du nœud ; vSphere : datastore existant (NFS : montage du même export)"""
from __future__ import annotations

import json
import re
import time

from . import config, db, proxmox, sshnode, vsphere


def _conn(ep: dict):
    if ep['kind'] == 'vsphere':
        return vsphere.Conn(ep)
    return proxmox.Pve(ep)


def inventory(ep: dict) -> dict:
    c = _conn(ep)
    try:
        if ep['kind'] == 'vsphere':
            return {'kind': 'vsphere', 'networks': c.networks(), 'folders': c.folder_tree(),
                    'pools': c.resource_pools(), 'datastores': c.datastores(), 'vms': c.vm_inventory(),
                    'hosts': [{'ref': h._moId, 'name': h.name} for h in c.view(vsphere.vim.HostSystem)]}
        nets = c.networks()
        return {'kind': 'proxmox', 'node': c.node, 'version': c.version(), 'networks': nets, 'pools': c.pools(),
                'storages': c.storages(), 'vms': c.vms(), 'free_disks': c.free_disks()}
    finally:
        c.close()


# ---------------------------------------------------------------------------------------------- correspondances
KINDS = ('network', 'folder', 'rpool', 'datastore')


def list_mappings(src: str, dst: str) -> list[dict]:
    rows = db.q('SELECT * FROM mapping WHERE src=? AND dst=? ORDER BY kind, src_label', (src, dst))
    for r in rows:
        r['spec'] = json.loads(r['spec'] or '{}')
    return rows


def set_mapping(kind: str, src: str, dst: str, src_ref: str, src_label: str, dst_ref: str | None,
                dst_label: str | None, action: str = 'map', spec: dict | None = None) -> dict:
    if kind not in KINDS:
        raise ValueError(f'type de correspondance inconnu : {kind}')
    if action not in ('map', 'create', 'ignore'):
        raise ValueError(f'action inconnue : {action}')
    row = db.one('SELECT id FROM mapping WHERE kind=? AND src=? AND dst=? AND src_ref=?', (kind, src, dst, src_ref))
    state = 'à créer' if action == 'create' else ('liée' if dst_ref else 'à faire')
    if action == 'ignore':
        state = 'ignorée'
    if row:
        db.x('UPDATE mapping SET src_label=?, dst_ref=?, dst_label=?, action=?, spec=?, state=? WHERE id=?',
             (src_label, dst_ref, dst_label, action, json.dumps(spec or {}), state, row['id']))
        mid = row['id']
    else:
        mid = db.new_id('m')
        db.x('INSERT INTO mapping(id, kind, src, dst, src_ref, src_label, dst_ref, dst_label, action, spec, state, '
             'created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)', (mid, kind, src, dst, src_ref, src_label, dst_ref,
                                                          dst_label, action, json.dumps(spec or {}), state,
                                                          int(time.time())))
    return db.one('SELECT * FROM mapping WHERE id=?', (mid,))


def delete_mapping(mid: str):
    db.x('DELETE FROM mapping WHERE id=?', (mid,))


def pve_id(text: str, maxlen: int = 32) -> str:
    return (re.sub(r'[^A-Za-z0-9_-]+', '-', text).strip('-') or 'kigrate')[:maxlen]


def vnet_id(tag: int | None, name: str) -> str:
    """Identifiant de VNet SDN (8 caractères au plus, lettre en tête)."""
    if tag:
        return f'kgv{int(tag)}'[:8]
    return ('kg' + re.sub(r'[^a-z0-9]', '', name.lower()))[:8]


def propose(src_inv: dict, dst_inv: dict) -> list[dict]:
    """Propositions automatiques : même nom, ou même VLAN, ou à créer."""
    out = []
    if dst_inv['kind'] == 'proxmox':
        vnets = {v['tag']: v for v in dst_inv['networks']['vnets'] if v.get('tag')}
        bridges = {b['name'] for b in dst_inv['networks']['bridges']}
        vus = set()
        for n in src_inv['networks']:
            # un groupe de ports standard existe sur chaque hôte : une seule proposition par nom
            if n['kind'] not in ('portgroup', 'dvportgroup') or n['name'] in vus:
                continue
            vus.add(n['name'])
            vlan = n.get('vlan') if isinstance(n.get('vlan'), int) else None
            if vlan and vlan in vnets:
                out.append({'kind': 'network', 'src_ref': n['name'], 'dst_ref': vnets[vlan]['vnet'], 'action': 'map',
                            'why': f'même VLAN {vlan}'})
            elif not vlan and 'vmbr0' in bridges:
                out.append({'kind': 'network', 'src_ref': n['name'], 'dst_ref': 'vmbr0', 'action': 'map',
                            'why': 'réseau sans VLAN → pont principal'})
            else:
                out.append({'kind': 'network', 'src_ref': n['name'], 'dst_ref': vnet_id(vlan, n['name']),
                            'action': 'create', 'why': f'VLAN {vlan} absent de la cible',
                            'spec': {'tag': vlan, 'alias': n['name']}})
        pools = {p['id'] for p in dst_inv['pools']}
        for f in src_inv['folders']:
            if f['kind'] != 'folder':
                continue
            pid = pve_id(f['path'].split('/', 1)[-1])
            out.append({'kind': 'folder', 'src_ref': f['ref'], 'dst_ref': pid,
                        'action': 'map' if pid in pools else 'create', 'why': 'pool de même chemin'})
        for r in src_inv['pools']:
            if r['root']:
                continue
            out.append({'kind': 'rpool', 'src_ref': r['ref'], 'dst_ref': 'rp-' + pve_id(r['name'], 28),
                        'action': 'create', 'why': 'étiquette + parts CPU', 'spec': {'as': 'tag', 'cpu': r['cpu'],
                                                                                  'memory': r['memory']}})
    return out


# ---------------------------------------------------------------------------------------------- recréation
SHARES_CPUUNITS = {'low': 512, 'normal': 1024, 'high': 2048}


def apply(src: dict, dst: dict, log) -> list[dict]:
    """Crée sur la cible les équivalents des correspondances « à créer » ; renvoie le compte rendu."""
    rows = [r for r in list_mappings(src['id'], dst['id']) if r['action'] == 'create' and r['state'] != 'créée']
    done = []
    c = _conn(dst)
    try:
        if dst['kind'] == 'proxmox':
            done = _apply_pve(c, rows, log)
        else:
            done = _apply_vs(c, rows, log)
    finally:
        c.close()
    for r in done:
        db.x('UPDATE mapping SET state=?, dst_ref=?, dst_label=? WHERE id=?',
             (r['state'], r['dst_ref'], r.get('dst_label') or r['dst_ref'], r['id']))
    return done


def _apply_pve(pve: proxmox.Pve, rows: list[dict], log) -> list[dict]:
    out = []
    net = pve.networks()
    sdn_changed = False
    for r in rows:
        spec = r['spec']
        try:
            if r['kind'] == 'network':
                bridge = spec.get('bridge') or 'vmbr0'
                br = next((b for b in net['bridges'] if b['name'] == bridge), None)
                if not br:
                    pve.create_bridge(bridge, ports=spec.get('ports', ''), vlan_aware=True,
                                      comment='kigrate')
                    log(f'pont {bridge} créé')
                    net = pve.networks()
                elif not br['vlan_aware']:
                    pve.set_vlan_aware(bridge)
                    log(f'pont {bridge} passé en « VLAN aware »')
                zone = spec.get('zone') or 'kigrate'
                if not any(z['zone'] == zone for z in net['zones']):
                    pve.create_vlan_zone(zone, bridge)
                    net['zones'].append({'zone': zone, 'type': 'vlan', 'bridge': bridge})
                    log(f'zone SDN VLAN {zone} sur {bridge} créée')
                vnet = r['dst_ref'] or vnet_id(spec.get('tag'), r['src_label'])
                if not any(v['vnet'] == vnet for v in net['vnets']):
                    pve.create_vnet(vnet, zone, spec.get('tag'), alias=spec.get('alias') or r['src_label'])
                    net['vnets'].append({'vnet': vnet, 'zone': zone, 'tag': spec.get('tag')})
                    log(f'VNet {vnet} (VLAN {spec.get("tag")}) créé pour {r["src_label"]}')
                sdn_changed = True
                out.append({**r, 'dst_ref': vnet, 'state': 'créée'})
            elif r['kind'] == 'folder':
                pid = r['dst_ref'] or pve_id(r['src_label'])
                if not any(p['id'] == pid for p in pve.pools()):
                    pve.create_pool(pid, comment=f'dossier vSphere {r["src_label"]} (kigrate)')
                    log(f'pool {pid} créé')
                out.append({**r, 'dst_ref': pid, 'state': 'créée'})
            elif r['kind'] == 'rpool':
                if spec.get('as') == 'pool':
                    pid = r['dst_ref'] or pve_id(r['src_label'])
                    if not any(p['id'] == pid for p in pve.pools()):
                        pve.create_pool(pid, comment=f'pool de ressources vSphere {r["src_label"]} (kigrate)')
                    out.append({**r, 'dst_ref': pid, 'state': 'créée'})
                else:
                    # les étiquettes Proxmox n'existent que portées par une VM : elles sont posées à la création
                    out.append({**r, 'dst_ref': r['dst_ref'] or 'rp-' + pve_id(r['src_label'], 28),
                                'state': 'créée'})
            elif r['kind'] == 'datastore':
                name = r['dst_ref'] or pve_id(r['src_label'], 20).lower()
                typ = spec.get('type', 'zfspool')
                if any(s['id'] == name for s in pve.storages()):
                    out.append({**r, 'dst_ref': name, 'state': 'créée'})
                    continue
                devs = spec.get('devices') or []
                if not devs:
                    raise RuntimeError('aucun disque libre choisi')
                if typ == 'zfspool':
                    pve.create_zfs_storage(name, devs, spec.get('raid', 'single'))
                elif typ == 'lvmthin':
                    pve.create_lvmthin_storage(name, devs[0])
                elif typ == 'nfs':
                    pve.create_nfs_storage(name, spec['server'], spec['export'])
                else:
                    raise RuntimeError(f'type de stockage {typ} non pris en charge')
                log(f'stockage {name} ({typ}) créé sur {", ".join(devs) or spec.get("server")}')
                out.append({**r, 'dst_ref': name, 'state': 'créée'})
        except (proxmox.PveError, RuntimeError, KeyError) as e:
            log(f'{r["kind"]} {r["src_label"]} : {e}')
            out.append({**r, 'state': f'échec : {str(e)[:200]}'})
    if sdn_changed:
        pve.sdn_apply()
        log('configuration SDN appliquée')
    return out


def _apply_vs(vc: vsphere.Conn, rows: list[dict], log) -> list[dict]:
    out = []
    for r in rows:
        spec = r['spec']
        try:
            if r['kind'] == 'folder':
                ref = vc.create_folder(spec['parent'], spec.get('name') or r['src_label'].split('/')[-1])
                log(f'dossier {r["src_label"]} créé')
                out.append({**r, 'dst_ref': ref, 'state': 'créée'})
            elif r['kind'] == 'rpool':
                ref = vc.create_resource_pool(spec['parent'], spec.get('name') or r['src_label'], spec.get('cpu'),
                                              spec.get('memory'))
                log(f'pool de ressources {r["src_label"]} créé')
                out.append({**r, 'dst_ref': ref, 'state': 'créée'})
            elif r['kind'] == 'network':
                for h in spec['hosts']:
                    vc.create_portgroup(h, spec.get('vswitch', 'vSwitch0'), spec.get('name') or r['src_label'],
                                        int(spec.get('tag') or 0))
                log(f'groupe de ports {r["src_label"]} (VLAN {spec.get("tag")}) créé')
                out.append({**r, 'dst_ref': spec.get('name') or r['src_label'], 'state': 'créée'})
            else:
                out.append({**r, 'state': 'échec : datastore vSphere à choisir parmi les existants'})
        except (vsphere.VsphereError, vsphere.vmodl.MethodFault, KeyError) as e:
            log(f'{r["kind"]} {r["src_label"]} : {e}')
            out.append({**r, 'state': f'échec : {str(e)[:200]}'})
    return out


def cpuunits_for(rpool_spec: dict) -> int | None:
    lvl = ((rpool_spec or {}).get('cpu') or {}).get('shares')
    return SHARES_CPUUNITS.get(lvl)


# ---------------------------------------------------------------------------------------------- plateformes
def add_endpoint(kind: str, name: str, host: str, username: str, secret: str, thumbprint: str,
                 ssh_fingerprint: str | None = None, node: str | None = None, root_password: str | None = None) -> dict:
    """Enregistre une plateforme après vérification réelle de la connexion (empreinte TLS épinglée ; pour Proxmox :
    clé d'hôte SSH épinglée, clé de l'appliance déposée si un mot de passe root est fourni, agent de nœud copié)."""
    if db.one('SELECT 1 FROM endpoint WHERE name=? OR (host=? AND kind=?)', (name, host, kind)):
        raise ValueError(f'plateforme {name} ({host}) déjà enregistrée')
    eid = db.new_id('e')
    ep = {'id': eid, 'kind': kind, 'name': name, 'host': host, 'username': username,
          'thumbprint': thumbprint.upper(), 'options': json.dumps({'node': node} if node else {})}
    db.write_secret(f'endpoint-{eid}', secret)
    opts = {'node': node} if node else {}
    try:
        if not config.SIMULATION:
            if kind == 'vsphere':
                c = vsphere.Conn(ep)
                try:
                    opts = {'instance_uuid': c.content.about.instanceUuid, 'version': c.content.about.fullName}
                finally:
                    c.close()
            else:
                if not ssh_fingerprint:
                    raise ValueError('empreinte SSH du nœud requise')
                sshnode.pin_host(host, ssh_fingerprint)
                if root_password:
                    sshnode.install_key(host, root_password)
                sshnode.ensure_agent(host)
                c = proxmox.Pve(ep)
                try:
                    opts = {'node': c.node, 'version': c.version()}
                finally:
                    c.close()
        if kind == 'proxmox':
            opts['ssh_fingerprint'] = ssh_fingerprint
    except Exception:
        db.delete_secret(f'endpoint-{eid}')
        raise
    db.x('INSERT INTO endpoint(id, kind, name, host, username, thumbprint, options, created) VALUES(?,?,?,?,?,?,?,?)',
         (eid, kind, name, host, username, thumbprint.upper(), json.dumps(opts), int(time.time())))
    return {'id': eid, **opts}
