"""Connecteur Proxmox VE : API REST (jeton d'API, certificat épinglé) pour l'inventaire, les réseaux, les pools, les
stockages et les VM ; SSH (sshnode) pour les volumes : chemins, instantanés, clones de test, agent de nœud.

Stockages cibles pris en charge par la réplication : « zfspool » (zvol) et « lvmthin » (volume fin LVM) ; ils
offrent les deux opérations dont le cycle a besoin, un instantané instantané (lecture cohérente de la réplication
inverse) et un clone inscriptible (test de migration sans toucher aux disques répliqués)."""
from __future__ import annotations

import hashlib
import json
import re
import shlex
import socket
import ssl
import time
import urllib.parse

import httpx

from . import adresses, db, sshnode, tls

SUPPORTED_STORAGE = ('zfspool', 'lvmthin')
_q = shlex.quote                         # tout nom lu sur une plateforme, avant une commande du nœud


class PveError(RuntimeError):
    pass


def _dhcp_pid(ns: str) -> str:
    """Fichier PID du serveur DHCP du réseau de test (agent de nœud)."""
    return f'/run/kigrate-dhcp-{ns}.pid'


def _noms_de_test(bridge: str, ns: str):
    """Noms du réseau de test, relus dans la base avant d'entrer dans une commande du nœud."""
    if not re.fullmatch(r'kgt[0-9]{1,12}', bridge) or not re.fullmatch(r'kigrate-t[0-9]{1,12}', ns):
        raise PveError('noms du réseau de test invalides')


def _veth(ns: str) -> str:
    """Extrémité hôte de la paire veth du réseau de test (15 caractères au plus, limite du noyau)."""
    return ('kgh' + ns.rsplit('-t', 1)[-1])[:15]


def fetch_thumbprint(host: str, port: int = 8006) -> str:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=10) as s, ctx.wrap_socket(s, server_hostname=host) as t:
        der = t.getpeercert(binary_form=True)
    h = hashlib.sha256(der).hexdigest().upper()
    return ':'.join(h[i:i + 2] for i in range(0, 64, 2))


def client_epingle(host: str, empreinte: str, entetes: dict, port: int = 8006) -> httpx.Client:
    """Le jeton d'API n'est jamais présenté à une autre machine, même si elle prend la place du nœud après un premier contrôle.
    Réponses demandées sans compression : la taille lue est la taille réelle."""
    return httpx.Client(base_url=f'https://{host}:{port}/api2/json', verify=tls.contexte_epingle(empreinte), timeout=60,
                        headers={**entetes, 'Accept-Encoding': 'identity'})


REPONSE_MAX = 16 << 20           # octets : l'API relaie aussi ce que répond l'agent invité d'une VM

REPONSE_DUREE = 600              # secondes
SORTIE_INVITE = 64 << 10         # caractères gardés (la fin) de la sortie d'une commande lancée dans l'invité


def vm_name(name: str) -> str:
    """Nom de VM Proxmox valide (format DNS : lettres, chiffres, « - » et « . », 63 caractères au plus)."""
    n = re.sub(r'[^A-Za-z0-9.-]+', '-', name).strip('-.').lower()
    return (n or 'vm')[:63]


def token_header(token_id: str, token_value: str) -> dict:
    """En-tête d'authentification par jeton d'API Proxmox (valeur lue dans le coffre local, jamais en dur)."""
    return {'Authorization': 'PVEAPIToken=' + token_id + '=' + token_value}


class Pve:
    def __init__(self, ep: dict):
        self.ep = ep
        self.host = ep['host']
        opts = json.loads(ep.get('options') or '{}')
        self.node = opts.get('node')
        self.token_id = ep['username']
        sec = db.read_secret(f'endpoint-{ep["id"]}')
        if not sec:
            raise PveError(f'jeton d\'API de {self.host} absent')
        got = fetch_thumbprint(self.host)
        if got != ep['thumbprint']:
            raise PveError(f'certificat de {self.host} inattendu ({got}) : connexion refusée')
        self.c = client_epingle(self.host, ep['thumbprint'], token_header(self.token_id, sec))
        if not self.node:
            self.node = self.get('/nodes')[0]['node']

    def close(self):
        self.c.close()

    # ------------------------------------------------------------------------------------------ REST
    def _requete(self, method: str, path: str, **kw) -> tuple[int, str]:
        """(statut, corps), taille du corps bornée."""
        b = bytearray()
        with tls.limite(REPONSE_DUREE), self.c.stream(method, path, **kw) as r:
            if r.headers.get('content-encoding', 'identity').lower() != 'identity':
                raise PveError(f'API Proxmox {method} {path} : réponse compressée refusée')
            for d in r.iter_raw():
                b += d
                if len(b) > REPONSE_MAX:
                    raise PveError(f'API Proxmox {method} {path} : réponse trop grosse')
        return r.status_code, b.decode('utf-8', 'replace')

    def _r(self, method: str, path: str, **kw):
        code, corps = self._requete(method, path, **kw)
        if code >= 400:
            try:
                d = json.loads(corps)
                msg = (d.get('message') or '') + (' ' + json.dumps(d['errors'], ensure_ascii=False) if d.get('errors') else '')
                msg = msg or json.dumps(d)
            except ValueError:
                msg = corps
            raise PveError(f'API Proxmox {method} {path} : {code} {str(msg).strip()[:400]}')
        return json.loads(corps).get('data')

    def get(self, path, **params):
        return self._r('GET', path, params=params or None)

    def post(self, path, **data):
        return self._r('POST', path, data=data)

    def put(self, path, **data):
        return self._r('PUT', path, data=data)

    def delete(self, path, **params):
        return self._r('DELETE', path, params=params or None)

    def wait(self, upid, what: str, timeout: int = 1800):
        if not upid or not str(upid).startswith('UPID:'):
            return upid
        node = upid.split(':')[1]
        t0 = time.time()
        while time.time() - t0 < timeout:
            st = self.get(f'/nodes/{node}/tasks/{urllib.parse.quote(upid)}/status')
            if st.get('status') == 'stopped':
                if st.get('exitstatus') != 'OK':
                    log = self.get(f'/nodes/{node}/tasks/{urllib.parse.quote(upid)}/log', limit=50)
                    tail = ' | '.join(l.get('t', '') for l in log[-6:])
                    raise PveError(f'{what} : {st.get("exitstatus")} ({tail[:400]})')
                return st
            time.sleep(1)
        raise PveError(f'{what} : délai dépassé')

    def ssh(self, cmd: str, **kw) -> str:
        return sshnode.run(self.host, cmd, **kw)

    # ------------------------------------------------------------------------------------------ inventaire
    def version(self) -> str:
        return self.get('/version').get('version')

    def nodes(self) -> list[dict]:
        return self.get('/nodes')

    def storages(self) -> list[dict]:
        out = []
        cfg = {s['storage']: s for s in self.get('/storage')}
        for s in self.get(f'/nodes/{self.node}/storage'):
            c = cfg.get(s['storage'], {})
            out.append({'id': s['storage'], 'type': s['type'], 'content': s.get('content', ''),
                        'shared': bool(s.get('shared')), 'active': bool(s.get('active')),
                        'total': s.get('total', 0), 'avail': s.get('avail', 0),
                        'pool': c.get('pool'), 'vgname': c.get('vgname'), 'thinpool': c.get('thinpool'),
                        'server': c.get('server'), 'export': c.get('export'),
                        'replication': s['type'] in SUPPORTED_STORAGE})
        return out

    def networks(self) -> dict:
        ifaces = self.get(f'/nodes/{self.node}/network')
        bridges, bonds, phys, vlans = [], [], [], []
        for i in ifaces:
            t = i.get('type')
            e = {'name': i['iface'], 'type': t, 'mtu': int(i['mtu']) if i.get('mtu') else 1500,
                 'cidr': i.get('cidr'), 'comment': (i.get('comments') or '').strip(), 'active': bool(i.get('active'))}
            if t in ('bridge', 'OVSBridge'):
                e.update(ports=(i.get('bridge_ports') or '').split(), vlan_aware=bool(i.get('bridge_vlan_aware')))
                bridges.append(e)
            elif t in ('bond', 'OVSBond'):
                e.update(slaves=(i.get('slaves') or '').split(), mode=i.get('bond_mode'))
                bonds.append(e)
            elif t == 'eth':
                phys.append(e)
            elif t == 'vlan':
                e.update(tag=i.get('vlan-id'), raw=i.get('vlan-raw-device'))
                vlans.append(e)
        zones, vnets = [], []
        try:
            zones = [{'zone': z['zone'], 'type': z['type'], 'bridge': z.get('bridge')}
                     for z in self.get('/cluster/sdn/zones')]
            vnets = [{'vnet': v['vnet'], 'zone': v['zone'], 'tag': v.get('tag'), 'alias': v.get('alias')}
                     for v in self.get('/cluster/sdn/vnets')]
        except PveError:
            pass
        return {'bridges': bridges, 'bonds': bonds, 'nics': phys, 'vlans': vlans, 'zones': zones, 'vnets': vnets}

    def pools(self) -> list[dict]:
        out = []
        for p in self.get('/pools'):
            d = self.get(f'/pools/{urllib.parse.quote(p["poolid"])}')
            out.append({'id': p['poolid'], 'comment': p.get('comment', ''),
                        'members': [m.get('vmid') or m.get('storage') for m in d.get('members', [])]})
        return out

    def vms(self) -> list[dict]:
        out = []
        for r in self.get('/cluster/resources', type='vm'):
            if r.get('type') != 'qemu':
                continue
            out.append({'vmid': r['vmid'], 'name': r.get('name'), 'status': r.get('status'), 'node': r['node'],
                        'pool': r.get('pool'), 'tags': r.get('tags', ''), 'maxdisk': r.get('maxdisk', 0),
                        'maxmem': r.get('maxmem', 0), 'template': bool(r.get('template'))})
        return out

    def free_disks(self) -> list[dict]:
        return [{'dev': d['devpath'], 'size': d['size'], 'model': d.get('model', ''), 'serial': d.get('serial', '')}
                for d in self.get(f'/nodes/{self.node}/disks/list', **{'include-partitions': 0})
                if d.get('used') in (None, '', 'unused') and not d.get('osdid', -1) >= 0 and d.get('type') != 'unknown']

    def next_vmid(self) -> int:
        return int(self.get('/cluster/nextid'))

    # ------------------------------------------------------------------------------------------ recréation
    def create_bridge(self, name: str, ports: str = '', vlan_aware: bool = True, mtu: int = 1500, comment: str = ''):
        args = {'type': 'bridge', 'iface': name, 'autostart': 1, 'bridge_vlan_aware': int(vlan_aware)}
        if ports:
            args['bridge_ports'] = ports
        if mtu and mtu != 1500:
            args['mtu'] = mtu
        if comment:
            args['comments'] = comment
        self.post(f'/nodes/{self.node}/network', **args)
        self.wait(self.put(f'/nodes/{self.node}/network'), f'application du réseau ({name})')

    def set_vlan_aware(self, name: str):
        cur = next(i for i in self.get(f'/nodes/{self.node}/network') if i['iface'] == name)
        args = {'type': 'bridge', 'bridge_vlan_aware': 1}
        for k in ('bridge_ports', 'cidr', 'gateway', 'comments', 'autostart', 'mtu'):
            if cur.get(k) not in (None, ''):
                args[k] = cur[k]
        self.put(f'/nodes/{self.node}/network/{name}', **args)
        self.wait(self.put(f'/nodes/{self.node}/network'), f'application du réseau ({name})')

    def create_vlan_zone(self, zone: str, bridge: str):
        self.post('/cluster/sdn/zones', zone=zone, type='vlan', bridge=bridge)

    def create_vnet(self, vnet: str, zone: str, tag: int | None, alias: str = ''):
        a = {'vnet': vnet, 'zone': zone}
        if tag:
            a['tag'] = tag
        if alias:
            a['alias'] = alias[:256]
        self.post('/cluster/sdn/vnets', **a)

    def sdn_apply(self):
        self.wait(self.put('/cluster/sdn'), 'application du SDN')

    def create_pool(self, poolid: str, comment: str = ''):
        self.post('/pools', poolid=poolid, comment=comment)

    def pool_add_vm(self, poolid: str, vmid: int):
        self.put('/pools', poolid=poolid, vms=str(vmid), **{'allow-move': 1})

    def create_zfs_storage(self, name: str, devices: list[str], raid: str = 'single'):
        self.wait(self.post(f'/nodes/{self.node}/disks/zfs', name=name, devices=','.join(devices),
                            raidlevel=raid, ashift=12, compression='lz4', add_storage=1), f'pool ZFS {name}')
        # volumes fins (sans refreservation) : la parcimonie des disques sources est conservée
        self.put(f'/storage/{name}', sparse=1)

    def create_lvmthin_storage(self, name: str, device: str):
        self.wait(self.post(f'/nodes/{self.node}/disks/lvmthin', name=name, device=device, add_storage=1),
                  f'LVM-thin {name}')

    def create_nfs_storage(self, sid: str, server: str, export: str):
        self.post('/storage', storage=sid, type='nfs', server=server, export=export, content='images')

    # ------------------------------------------------------------------------------------------ VM
    def vm_config(self, vmid: int) -> dict:
        return self.get(f'/nodes/{self.node}/qemu/{vmid}/config')

    def vm_status(self, vmid: int) -> dict:
        return self.get(f'/nodes/{self.node}/qemu/{vmid}/status/current')

    def vm_exists(self, vmid: int) -> bool:
        return any(v['vmid'] == vmid for v in self.vms())

    def create_vm(self, vmid: int, **cfg):
        self.wait(self.post(f'/nodes/{self.node}/qemu', vmid=vmid, **cfg), f'création de la VM {vmid}')

    def set_vm(self, vmid: int, **cfg):
        self.wait(self.post(f'/nodes/{self.node}/qemu/{vmid}/config', **cfg), f'configuration de la VM {vmid}')

    def lock(self, vmid: int):
        """Verrou Proxmox « create » : la VM répliquée ne peut pas être démarrée tant que la source tourne."""
        self.ssh(f'qm set {int(vmid)} --lock create')

    def unlock(self, vmid: int):
        self.ssh(f'qm unlock {int(vmid)}')

    def start(self, vmid: int, timeout: int = 300):
        self.wait(self.post(f'/nodes/{self.node}/qemu/{vmid}/status/start', timeout=timeout), f'démarrage de {vmid}')

    def dernier_demarrage(self, vmid: int) -> tuple[str, str]:
        """(identifiant, résultat) de la dernière tâche de démarrage de la VM, ('', '') sans démarrage connu."""
        l = self.get(f'/nodes/{self.node}/tasks', vmid=vmid, typefilter='qmstart', source='all', limit=50) or []
        t = max(l, key=lambda x: x.get('starttime') or 0, default={})
        return t.get('upid') or '', t.get('status') or ''

    def stop(self, vmid: int):
        self.wait(self.post(f'/nodes/{self.node}/qemu/{vmid}/status/stop'), f'arrêt de {vmid}')

    def shutdown(self, vmid: int, timeout: int = 300, force: bool = True):
        self.wait(self.post(f'/nodes/{self.node}/qemu/{vmid}/status/shutdown', timeout=timeout,
                            forceStop=int(force)), f'arrêt propre de {vmid}', timeout=timeout + 60)

    def suspend(self, vmid: int):
        self.wait(self.post(f'/nodes/{self.node}/qemu/{vmid}/status/suspend'), f'pause de {vmid}')

    def resume(self, vmid: int):
        self.wait(self.post(f'/nodes/{self.node}/qemu/{vmid}/status/resume'), f'reprise de {vmid}')

    def destroy(self, vmid: int):
        self.wait(self.delete(f'/nodes/{self.node}/qemu/{vmid}', purge=1, **{'destroy-unreferenced-disks': 1}),
                  f'suppression de {vmid}')

    def alloc_disk(self, storage: str, vmid: int, size: int, index: int) -> str:
        """Volume brut vm-<vmid>-disk-<index> de `size` octets (arrondi au Kio) ; renvoie son volid."""
        name = f'vm-{vmid}-disk-{index}'
        return self.post(f'/nodes/{self.node}/storage/{storage}/content', vmid=vmid, filename=name,
                         size=str(-(-size // 1024)), format='raw')   # en Kio, sans suffixe

    def path(self, volid: str) -> str:
        p = self.ssh(f'pvesm path {shlex.quote(volid)}').strip()
        if p.startswith('/dev/') and '/dev/zvol/' not in p:
            self.ssh(f'lvchange -ay {shlex.quote(p[5:])} 2>/dev/null || true')
        return p

    def agent(self, vmid: int, cmd: str, method: str = 'GET', **args):
        return self._r(method, f'/nodes/{self.node}/qemu/{vmid}/agent/{cmd}',
                       **({'params': args} if method == 'GET' else {'data': args}))

    def agent_ping(self, vmid: int) -> bool:
        try:
            self.agent(vmid, 'ping', 'POST')
            return True
        except PveError:
            return False

    def agent_exec(self, vmid: int, command: list[str], input_data: str | None = None, timeout: int = 300) -> dict:
        args = {'command': command}
        if input_data is not None:
            args['input-data'] = input_data
        code, corps = self._requete('POST', f'/nodes/{self.node}/qemu/{vmid}/agent/exec', json=args)
        if code >= 400:
            raise PveError(f'exécution dans l\'invité : {code} {corps[:300]}')
        pid = json.loads(corps)['data']['pid']
        t0 = time.time()
        while time.time() - t0 < timeout:
            try:
                st = self.agent(vmid, 'exec-status', 'GET', pid=pid)
            except PveError as e:
                # agent momentanément absent (redémarrage du service quand Windows installe les périphériques
                # VirtIO au premier démarrage) : on réessaie ; s'il revient sans connaître le processus, la commande
                # a été interrompue avec lui
                if 'not running' in str(e) or 'timeout' in str(e).lower():
                    time.sleep(2)
                    continue
                if 'pid' in str(e).lower():
                    raise PveError(f'exécution dans l\'invité : agent redémarré pendant la commande ({e})') from e
                raise
            if st.get('exited'):
                return {'exitcode': st.get('exitcode'), 'out': str(st.get('out-data') or '')[-SORTIE_INVITE:],
                        'err': str(st.get('err-data') or '')[-SORTIE_INVITE:]}
            time.sleep(1)
        raise PveError('exécution dans l\'invité : délai dépassé')

    # ------------------------------------------------------------------------------------------ volumes
    def storage_info(self, storage: str) -> dict:
        s = next((x for x in self.storages() if x['id'] == storage), None)
        if not s:
            raise PveError(f'stockage {storage} absent du nœud {self.node}')
        return s

    def _vol(self, storage: str, volname: str) -> tuple[dict, str]:
        s = self.storage_info(storage)
        if s['type'] == 'zfspool':
            return s, f'{s["pool"]}/{volname}'
        if s['type'] == 'lvmthin':
            return s, f'{s["vgname"]}/{volname}'
        raise PveError(f'stockage {storage} de type {s["type"]} non pris en charge (zfspool, lvmthin)')

    def snapshot_volume(self, storage: str, volname: str, snap: str) -> str:
        """Instantané d'un volume ; renvoie le chemin du périphérique en lecture."""
        s, full = self._vol(storage, volname)
        if s['type'] == 'zfspool':
            self.ssh(f'zfs set snapdev=visible {_q(full)} && zfs snapshot {_q(f"{full}@{snap}")} && udevadm settle')
            dev = f'/dev/zvol/{full}@{snap}'
            self.ssh(f'for i in $(seq 1 30); do [ -b {_q(dev)} ] && exit 0; sleep 0.5; done; exit 1')
            return dev
        self.ssh(f'lvcreate -q -s -n {_q(f"{volname}-{snap}")} {_q(full)} && '
                 f'lvchange -q -ay -K {_q(f"{full}-{snap}")}')
        return f'/dev/{s["vgname"]}/{volname}-{snap}'

    def drop_snapshot(self, storage: str, volname: str, snap: str):
        s, full = self._vol(storage, volname)
        if s['type'] == 'zfspool':
            self.ssh(f'zfs destroy {_q(f"{full}@{snap}")} 2>/dev/null || true')
        else:
            self.ssh(f'lvremove -q -y {_q(f"{full}-{snap}")} 2>/dev/null || true')

    def list_snapshots(self, storage: str, volname: str) -> list[str]:
        s, full = self._vol(storage, volname)
        if s['type'] == 'zfspool':
            out = self.ssh(f'zfs list -H -t snapshot -o name {_q(full)} 2>/dev/null || true')
            return [l.split('@', 1)[1] for l in out.split() if '@' in l]
        out = self.ssh(f'lvs --noheadings -o lv_name {_q(s["vgname"])} 2>/dev/null || true')
        return [l.strip()[len(volname) + 1:] for l in out.splitlines() if l.strip().startswith(volname + '-')]

    def clone_volume(self, storage: str, volname: str, snap: str, new_volname: str):
        """Clone inscriptible d'un volume au point `snap` (test de migration) ; les disques répliqués ne changent
        pas et la réplication continue."""
        s, full = self._vol(storage, volname)
        if s['type'] == 'zfspool':
            point = _q(f'{full}@{snap}')
            self.ssh(f'zfs snapshot {point} && zfs clone {point} {_q(f"{s['pool']}/{new_volname}")}')
        else:
            self.ssh(f'lvcreate -q -s -kn -n {_q(new_volname)} {_q(full)} && '
                     f'lvchange -q -ay {_q(f"{s['vgname']}/{new_volname}")}')

    def drop_clone_base(self, storage: str, volname: str, snap: str):
        s, full = self._vol(storage, volname)
        if s['type'] == 'zfspool':
            self.ssh(f'zfs destroy {_q(f"{full}@{snap}")} 2>/dev/null || true')

    def volume_exists(self, storage: str, volname: str) -> bool:
        s, full = self._vol(storage, volname)
        if s['type'] == 'zfspool':
            return self.ssh(f'zfs list -H -o name {_q(full)} >/dev/null 2>&1 && echo oui || echo non').strip() == 'oui'
        return self.ssh(f'lvs {_q(full)} >/dev/null 2>&1 && echo oui || echo non').strip() == 'oui'

    # ------------------------------------------------------------------------------------------ réseau de test
    def isolated_network(self, bridge: str, ns: str, probe_cidr: str, leases: list[tuple[str, str, int]] = ()):
        """Pont sans port physique pour les tests de migration, et espace de noms réseau de sonde relié au pont
        (adresse probe_cidr) d'où l'appliance lance les contrôles ; rien n'est routé vers le réseau de production.
        leases [(mac, ip, préfixe)] : serveur DHCP de l'agent dans l'espace de noms, pour qu'une VM configurée en DHCP
        retrouve dans le réseau de test l'adresse qu'elle a sur la source (sans lui, adresse APIPA et contrôles
        impossibles) ; sans effet sur une VM en adresse fixe."""
        probe_cidr = adresses.interface(probe_cidr).with_prefixlen
        _noms_de_test(bridge, ns)
        veth = _veth(ns)
        # la VM de test est reliée au nœud par ce pont : le nœud n'y a aucune adresse (IPv6 coupé avant de l'allumer, sinon le
        # noyau en crée une), n'y répond pas et n'en relaie rien ; ce qui lui est destiné, diffusion comprise, est jeté (tc).
        # Le trafic entre la VM et la sonde passe d'un port à l'autre du pont, sans monter jusqu'au nœud. Un réglage refusé arrête le test (set -e).
        self.ssh(f'''set -e
ferme() {{
  if [ -d /proc/sys/net/ipv6 ]; then echo 1 > /proc/sys/net/ipv6/conf/$1/disable_ipv6; fi
  echo 1 > /proc/sys/net/ipv4/conf/$1/rp_filter
  echo 8 > /proc/sys/net/ipv4/conf/$1/arp_ignore
  echo 0 > /proc/sys/net/ipv4/conf/$1/forwarding
}}
ip link show {bridge} >/dev/null 2>&1 || ip link add {bridge} type bridge
ferme {bridge}
tc qdisc replace dev {bridge} clsact
tc filter replace dev {bridge} ingress pref 1 handle 1 matchall action drop
ip link set {bridge} up
ip netns list | grep -qw {ns} || ip netns add {ns}
if ! ip -n {ns} link show kgp0 >/dev/null 2>&1; then
  ip link add {veth} type veth peer name kgp0 netns {ns}
  ferme {veth}
  ip link set {veth} master {bridge} up
  ip -n {ns} link set lo up
  ip -n {ns} link set kgp0 up
fi
ip -n {ns} addr flush dev kgp0
ip -n {ns} addr add {probe_cidr} dev kgp0''')
        if leases:
            sshnode.ensure_agent(self.host)
            spec = ' '.join(shlex.quote(f'{mac},{ip},{int(prefix)}') for mac, ip, prefix in leases)
            pid = _dhcp_pid(ns)
            self.ssh(f'[ -f {pid} ] && kill $(cat {pid}) 2>/dev/null; '
                     f'ip netns exec {ns} setsid python3 {sshnode.AGENT_PATH} dhcp kgp0 '
                     f'{shlex.quote(probe_cidr.split("/")[0])} {spec} </dev/null >/dev/null 2>&1 & echo $! > {pid}')

    def drop_isolated_network(self, bridge: str, ns: str):
        _noms_de_test(bridge, ns)
        pid = _dhcp_pid(ns)
        self.ssh(f'[ -f {pid} ] && kill $(cat {pid}) 2>/dev/null; rm -f {pid}; ip netns del {ns} 2>/dev/null || true; ip link del {_veth(ns)} 2>/dev/null || true; '
                 f'ip link del {bridge} 2>/dev/null || true')
