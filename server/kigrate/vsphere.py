"""Connecteur vSphere (pyVmomi, API REST d'automatisation pour les étiquettes).

Lecture des disques sans VDDK : snapshot, zones modifiées par VirtualMachine.QueryChangedDiskAreas (CBT), puis
lecture du disque gelé rattaché à l'appliance (hotadd.py, mode « independent_nonpersistent »). Écriture (réplication
inverse, VM source éteinte) : disque de la source rattaché à l'appliance en mode persistant.

Inventaire pour l'assistant : réseaux (vSwitch standard, vDS, groupes de ports et VLAN), dossiers, pools de
ressources (réservations, limites, parts), datastores, VM ; verrou de démarrage (AuthorizationManager.DisableMethods)
et migration à chaud entre vCenter (RelocateVM_Task avec ServiceLocator)."""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import socket
import ssl
import time
import urllib.parse

from pyVim.connect import Disconnect, SmartConnect
from pyVmomi import vim, vmodl

from . import db, tls
from .repli import cbt, garde


class VsphereError(RuntimeError):
    pass


# ---------------------------------------------------------------------------------------------- certificats
def fetch_thumbprint(host: str, port: int = 443) -> tuple[str, str]:
    """Empreinte SHA-256 (hex avec deux-points) et PEM du certificat présenté par host."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=10) as s, ctx.wrap_socket(s, server_hostname=host) as t:
        der = t.getpeercert(binary_form=True)
    return fmt_fp(hashlib.sha256(der).hexdigest()), ssl.DER_cert_to_PEM_cert(der)


def fmt_fp(hexd: str) -> str:
    h = hexd.replace(':', '').upper()
    return ':'.join(h[i:i + 2] for i in range(0, len(h), 2))


def pem_thumbprint(pem: bytes | str) -> str:
    if isinstance(pem, (bytes, bytearray)):
        pem = bytes(pem).decode()
    der = ssl.PEM_cert_to_DER_cert(pem)
    return fmt_fp(hashlib.sha256(der).hexdigest())



REPONSE_MAX = 64 << 20          # octets : réponse d'un vCenter ou d'un hôte
JOURNAL_MAX = 16 << 20          # octets lus au plus d'un journal écrit dans la machine migrée


class Reponse:
    """Réponse d'un appel HTTPS épinglé (statut, corps, texte, json)."""

    def __init__(self, status: int, content: bytes, lus: int | None = None, entier: bool = True):
        self.status_code = status
        self.content = content
        self.lus = len(content) if lus is None else lus
        self.entier = entier

    @property
    def text(self) -> str:
        return self.content.decode('utf-8', 'replace')

    def json(self):
        return json.loads(self.content)


def connexion_epinglee(host: str, thumbprint: str, port: int = 443, timeout: int = 30):
    """Connexion HTTPS dont le certificat présenté est comparé à l'empreinte SHA-256 épinglée AVANT tout envoi
    (identifiants, cookie de session, données d'invité) : jamais de requête vers un certificat non épinglé."""
    if not thumbprint:
        raise VsphereError(f'aucune empreinte épinglée pour {host} : connexion refusée')
    c = http.client.HTTPSConnection(host, port, context=tls.contexte_epingle(thumbprint), timeout=timeout)
    try:
        c.connect()
    except ssl.SSLCertVerificationError:
        c.close()
        raise VsphereError(f'certificat de {host} différent de l\'empreinte épinglée : connexion refusée') from None
    return c


def https_epingle(url: str, thumbprint: str, method: str = 'GET', body: bytes | None = None,
                  headers: dict | None = None, timeout: int = 30, limite: int = REPONSE_MAX,
                  fin: int | None = None, duree: float = 600) -> Reponse:
    """Requête HTTPS vers url, certificat vérifié par connexion_epinglee ; limite = taille maximale du corps lu, erreur
    au-delà. fin : ne garder que les fin derniers octets, et s'arrêter à la limite sans erreur (Reponse.lus, entier)."""
    u = urllib.parse.urlsplit(url)
    if u.scheme != 'https' or not u.hostname:
        raise VsphereError(f'adresse refusée : {url[:80]}')
    c = connexion_epinglee(u.hostname, thumbprint, u.port or 443, timeout)
    try:
        with tls.limite(duree + 60):          # en-têtes compris ; le corps est arrêté avant, sans erreur si fin est donné
            return _echange(c, u, method, body, headers, limite, fin, duree)
    finally:
        c.close()


def _echange(c, u, method, body, headers, limite, fin, duree) -> Reponse:
    c.request(method, (u.path or '/') + (f'?{u.query}' if u.query else ''), body=body, headers=headers or {})
    r = c.getresponse()
    buf, lus, entier, t0 = bytearray(), 0, True, time.monotonic()
    while b := r.read1(1 << 18):
        buf += b
        lus += len(b)
        if lus > limite or time.monotonic() - t0 > duree:
            if fin is None:
                raise VsphereError(f'{u.path} : réponse trop grosse ou trop lente')
            entier = False
            break
        if fin is not None and len(buf) > 2 * fin:
            del buf[:-fin]
    return Reponse(r.status, bytes(buf if fin is None else buf[-fin:]), lus, entier)


def empreinte_hote(host_obj) -> str:
    """Empreinte SHA-256 du certificat d'un hôte ESXi, lue dans vCenter (HostSystem.config.certificate, PEM) :
    les transferts de fichiers d'invité vont directement à l'hôte."""
    pem = bytes(host_obj.config.certificate or b'')
    if not pem:
        raise VsphereError(f'certificat de l\'hôte {host_obj.name} absent de vCenter : transfert refusé')
    return pem_thumbprint(pem)


def check_pinned(host: str, expected: str):
    got, _ = fetch_thumbprint(host)
    if got != expected:
        raise VsphereError(f'certificat de {host} inattendu ({got}, épinglé {expected}) : connexion refusée')


# ---------------------------------------------------------------------------------------------- connexion
APPEL_DUREE, APPEL_MAX = 1800, 128 << 20          # un appel SOAP ; les tâches longues sont suivies par des appels courts


def _borner_appels(stub):
    """Durée et taille totales de chaque réponse : le délai de lecture repart à chaque octet reçu."""
    appel = stub.InvokeMethod

    def borne(*a, **k):
        with tls.limite(APPEL_DUREE, APPEL_MAX):
            return appel(*a, **k)
    stub.InvokeMethod = borne


class Conn:
    """Connexion à un vCenter enregistré (compte de service de kigrate)."""

    def __init__(self, vc: dict, delai: float = 600):
        self.vc = vc
        pwd = db.read_secret(f'endpoint-{vc["id"]}')
        if not pwd:
            raise VsphereError(f'mot de passe du vCenter {vc["host"]} absent')
        check_pinned(vc['host'], vc['thumbprint'])
        try:
            # empreinte contrôlée à chaque connexion : pyVmomi lit la liste des versions du serveur avant de la vérifier lui-même
            with tls.limite(180, 8 << 20):
                self.si = SmartConnect(host=vc['host'], user=vc['username'], pwd=pwd, sslContext=tls.contexte_epingle(vc['thumbprint'], delai),
                                       thumbprint=vc['thumbprint'].replace(':', '').lower(), connectionPoolTimeout=60)
        except vim.fault.InvalidLogin:
            raise VsphereError(f'identifiants refusés par {vc["host"]}') from None
        except (OSError, vmodl.MethodFault) as e:
            raise VsphereError(f'vCenter {vc["host"]} injoignable : {e}') from None
        _borner_appels(self.si._stub)
        self.content = self.si.content
        self._pwd = pwd
        self._rest: str | None = None

    def close(self):
        try:
            Disconnect(self.si)
        except Exception:  # noqa: BLE001 - fermeture best effort d'une session déjà expirée
            pass
        if self._rest:
            try:
                https_epingle(f'https://{self.vc["host"]}/api/session', self.vc['thumbprint'], 'DELETE',
                              headers={'vmware-api-session-id': self._rest}, timeout=10)
            except (OSError, VsphereError):
                pass

    # ------------------------------------------------------------------------------------------ inventaire
    def view(self, typ, root=None):
        v = self.content.viewManager.CreateContainerView(root or self.content.rootFolder, [typ], True)
        try:
            return list(v.view)
        finally:
            v.Destroy()

    def by_moid(self, typ, moid: str):
        o = typ(moid, self.si._stub)
        try:
            o.name  # noqa: B018 - lève ManagedObjectNotFound si l'objet n'existe plus
        except vmodl.fault.ManagedObjectNotFound:
            raise VsphereError(f'objet {moid} introuvable dans vCenter') from None
        return o

    def vm_by_uuid(self, uuid: str):
        vm = self.content.searchIndex.FindByUuid(None, uuid, True, True)
        if not vm:
            raise VsphereError(f'VM {uuid} introuvable dans vCenter')
        return vm

    def collect(self, typ, props: list[str]) -> list[tuple]:
        """Propriétés de tous les objets d'un type en un seul appel au PropertyCollector : [(objet, {prop: val})]."""
        view = self.content.viewManager.CreateContainerView(self.content.rootFolder, [typ], True)
        try:
            ospec = vmodl.query.PropertyCollector.ObjectSpec(obj=view, skip=True, selectSet=[
                vmodl.query.PropertyCollector.TraversalSpec(name='t', path='view', skip=False, type=vim.view.ContainerView)])
            pspec = vmodl.query.PropertyCollector.PropertySpec(type=typ, pathSet=props)
            res = self.content.propertyCollector.RetrieveContents(
                [vmodl.query.PropertyCollector.FilterSpec(objectSet=[ospec], propSet=[pspec])])
            return [(o.obj, {x.name: x.val for x in o.propSet}) for o in res]
        finally:
            view.Destroy()

    def vm_inventory(self) -> list[dict]:
        """VM (hors modèles et vCLS) pour l'assistant : dossier, pool de ressources, disques, réseaux, datastores."""
        props = ['name', 'config.instanceUuid', 'config.template', 'runtime.powerState', 'parent', 'resourcePool',
                 'config.guestFullName', 'config.hardware.numCPU', 'config.hardware.memoryMB', 'guest.ipAddress',
                 'guest.toolsRunningStatus', 'config.hardware.device', 'datastore', 'network', 'config.firmware',
                 'runtime.host']
        names = {o._moId: p.get('name') for o, p in self.collect(vim.Network, ['name'])}
        names.update({o._moId: p.get('name') for o, p in self.collect(vim.Datastore, ['name'])})
        hosts = {o._moId: p.get('name') for o, p in self.collect(vim.HostSystem, ['name'])}
        out = []
        for o, p in self.collect(vim.VirtualMachine, props):
            if p.get('config.template') or not p.get('config.instanceUuid') or (p.get('name') or '').startswith('vCLS'):
                continue
            disks = [d for d in p.get('config.hardware.device') or [] if isinstance(d, vim.vm.device.VirtualDisk)]
            out.append({'ref': o._moId, 'uuid': p['config.instanceUuid'], 'name': p['name'],
                        'power': p.get('runtime.powerState'), 'folder': p['parent']._moId if p.get('parent') else None,
                        'pool': p['resourcePool']._moId if p.get('resourcePool') else None,
                        'guest': p.get('config.guestFullName'), 'cpu': p.get('config.hardware.numCPU'),
                        'memory_mb': p.get('config.hardware.memoryMB'), 'ip': p.get('guest.ipAddress'),
                        'tools': p.get('guest.toolsRunningStatus'),
                        'disks_gb': round(sum(d.capacityInBytes for d in disks) / 2 ** 30, 1),
                        'datastores': [names.get(d._moId, d._moId) for d in p.get('datastore') or []],
                        'networks': [names.get(n._moId, n._moId) for n in p.get('network') or []],
                        'firmware': p.get('config.firmware'),
                        'host': hosts.get(p['runtime.host']._moId) if p.get('runtime.host') else None})
        return out

    def folders(self) -> list[dict]:
        """Dossiers de VM et centres de données (objets auxquels un SLA peut être affecté)."""
        out = []
        for dc in self.view(vim.Datacenter):
            out.append({'moid': dc._moId, 'name': dc.name, 'kind': 'datacenter', 'parent': None,
                        'path': dc.name, 'vm_folder': dc.vmFolder._moId})

            def walk(f, path):
                for ch in f.childEntity:
                    if isinstance(ch, vim.Folder):
                        p = f'{path}/{ch.name}'
                        out.append({'moid': ch._moId, 'name': ch.name, 'kind': 'folder', 'parent': f._moId,
                                    'path': p})
                        walk(ch, p)
            walk(dc.vmFolder, dc.name)
        return out

    def ancestors(self, moid_parent: str | None, parents: dict[str, str | None]) -> list[str]:
        out = []
        while moid_parent:
            out.append(moid_parent)
            moid_parent = parents.get(moid_parent)
        return out

    def parent_map(self) -> dict[str, str | None]:
        """moid → parent pour dossiers, centres de données, clusters, hôtes (résolution d'héritage des SLA)."""
        m: dict[str, str | None] = {}
        for typ in (vim.Folder, vim.Datacenter, vim.ClusterComputeResource, vim.ComputeResource, vim.HostSystem):
            for o in self.view(typ):
                try:
                    m[o._moId] = o.parent._moId if o.parent else None
                except vmodl.fault.ManagedObjectNotFound:
                    continue
        # le dossier racine des VM d'un centre de données a pour parent le centre de données
        return m

    # ------------------------------------------------------------------------------------------ REST (étiquettes)
    def rest(self, method: str, path: str, **kw):
        base = f'https://{self.vc["host"]}'
        if not self._rest:
            jeton = base64.b64encode(f'{self.vc["username"]}:{self._pwd}'.encode()).decode()
            r = https_epingle(base + '/api/session', self.vc['thumbprint'], 'POST',
                              headers={'Authorization': f'Basic {jeton}'}, timeout=20)
            if r.status_code not in (200, 201):
                raise VsphereError(f'session REST refusée ({r.status_code})')
            self._rest = r.json()
        h = {'vmware-api-session-id': self._rest}
        body = None
        if 'json' in kw:
            body = json.dumps(kw.pop('json')).encode()
            h['Content-Type'] = 'application/json'
        if kw:
            raise VsphereError(f'paramètre REST non pris en charge : {sorted(kw)}')
        r = https_epingle(base + path, self.vc['thumbprint'], method, body=body, headers=h, timeout=30)
        if r.status_code >= 400:
            raise VsphereError(f'API REST {path} : {r.status_code} {r.text[:200]}')
        return r.json() if r.content else None

    def tags(self) -> list[dict]:
        cats = {}
        for cid in self.rest('GET', '/api/cis/tagging/category') or []:
            c = self.rest('GET', f'/api/cis/tagging/category/{cid}')
            cats[cid] = c['name']
        out = []
        for tid in self.rest('GET', '/api/cis/tagging/tag') or []:
            t = self.rest('GET', f'/api/cis/tagging/tag/{tid}')
            out.append({'id': tid, 'name': t['name'], 'category': cats.get(t['category_id'], '?'),
                        'category_id': t['category_id']})
        return out

    def tagged_objects(self, tag_ids: list[str]) -> dict[str, list[str]]:
        if not tag_ids:
            return {}
        r = self.rest('POST', '/api/cis/tagging/tag-association?action=list-attached-objects-on-tags',
                      json={'tag_ids': tag_ids}) or []
        return {x['tag_id']: [o['id'] for o in x['object_ids'] if o['type'] == 'VirtualMachine'] for x in r}

    # ------------------------------------------------------------------------------------------ tâches
    def wait(self, task, what: str, timeout: int = 3600, progress=None, glissant: bool = False):
        """progress(part faite) : seulement quand elle change. glissant : le délai repart à chaque avancement."""
        t0, vu = time.time(), None
        while task.info.state in (vim.TaskInfo.State.running, vim.TaskInfo.State.queued):
            if time.time() - t0 > timeout:
                raise VsphereError(f'{what} : délai dépassé')
            p = task.info.progress
            if p is not None and p != vu:
                vu = p
                if progress:
                    progress(p / 100)
                if glissant:
                    t0 = time.time()
            time.sleep(1)
        if task.info.state != vim.TaskInfo.State.success:
            err = task.info.error
            raise VsphereError(f'{what} : {err.msg if err else task.info.state}')
        return task.info.result

    # ------------------------------------------------------------------------------------------ sauvegarde
    def ensure_cbt(self, vm, log) -> bool:
        """Active le suivi des blocs modifiés ; renvoie True s'il vient d'être activé (bibliothèque commune repli)."""
        return cbt.activer_cbt(vm, self.wait, log, 'kigrate-cbt')

    def snapshot(self, vm, name: str, quiesce: bool):
        return self.wait(vm.CreateSnapshot_Task(name=name, description='point de sauvegarde kigrate', memory=False,
                                                quiesce=quiesce), 'snapshot', timeout=1800)

    def remove_snapshot(self, snap, progress=None):
        """Suppression et consolidation : peut durer des heures sur un grand disque très modifié. Attendue tant qu'elle avance,
        une heure au plus sans avancement."""
        self.wait(snap.RemoveSnapshot_Task(removeChildren=False, consolidate=True), 'suppression du snapshot',
                  timeout=3600, progress=progress, glissant=True)

    def snapshot_disks(self, snap) -> list[dict]:
        return cbt.disques_snapshot(snap, VsphereError)

    def changed_areas(self, vm, snap, disk_key: int, capacity: int, change_id: str) -> list[list[int]]:
        """Zones modifiées depuis change_id (« * » : zones allouées du disque)."""
        return cbt.zones_modifiees(vm, snap, disk_key, capacity, change_id)

    # ------------------------------------------------------------------------------------------ configuration
    def vm_config(self, vm) -> dict:
        """Description de la VM pour le manifeste du point (reconstruction OVF à la restauration)."""
        c = vm.config
        ctrls = {}
        for d in c.hardware.device:
            if isinstance(d, vim.vm.device.ParaVirtualSCSIController):
                ctrls[d.key] = ('pvscsi', d.busNumber)
            elif isinstance(d, vim.vm.device.VirtualLsiLogicSASController):
                ctrls[d.key] = ('lsilogicsas', d.busNumber)
            elif isinstance(d, vim.vm.device.VirtualLsiLogicController):
                ctrls[d.key] = ('lsilogic', d.busNumber)
            elif isinstance(d, vim.vm.device.VirtualBusLogicController):
                ctrls[d.key] = ('buslogic', d.busNumber)
            elif isinstance(d, vim.vm.device.VirtualAHCIController):
                ctrls[d.key] = ('sata', d.busNumber)
            elif isinstance(d, vim.vm.device.VirtualNVMEController):
                ctrls[d.key] = ('nvme', d.busNumber)
        disks, nics = [], []
        for d in c.hardware.device:
            if isinstance(d, vim.vm.device.VirtualDisk):
                kind, bus = ctrls.get(d.controllerKey, ('pvscsi', 0))
                disks.append({'key': d.key, 'label': d.deviceInfo.label, 'capacity': d.capacityInBytes,
                              'controller': kind, 'bus': bus, 'unit': d.unitNumber,
                              'thin': bool(getattr(d.backing, 'thinProvisioned', False))})
            elif isinstance(d, vim.vm.device.VirtualEthernetCard):
                typ = {vim.vm.device.VirtualVmxnet3: 'vmxnet3', vim.vm.device.VirtualE1000e: 'e1000e',
                       vim.vm.device.VirtualE1000: 'e1000'}.get(type(d), 'vmxnet3')
                net = getattr(d.backing, 'deviceName', None)
                port = getattr(d.backing, 'port', None)
                if port is not None:
                    try:
                        pg = next((n for n in vm.network if isinstance(n, vim.dvs.DistributedVirtualPortgroup)
                                   and n.key == port.portgroupKey), None)
                        net = pg.name if pg else net
                    except vmodl.fault.ManagedObjectNotFound:
                        pass
                nics.append({'label': d.deviceInfo.label, 'type': typ, 'network': net or '', 'mac': d.macAddress})
        return {'name': vm.name, 'uuid': c.instanceUuid, 'bios_uuid': c.uuid, 'guest_id': c.guestId,
                'guest_full_name': c.guestFullName, 'num_cpu': c.hardware.numCPU,
                'cores_per_socket': c.hardware.numCoresPerSocket, 'memory_mb': c.hardware.memoryMB,
                'firmware': c.firmware, 'secure_boot': bool(getattr(c.bootOptions, 'efiSecureBootEnabled', False)),
                'hw_version': c.version, 'disks': disks, 'nics': nics,
                'annotation': c.annotation or '', 'moid': vm._moId,
                'host': vm.runtime.host.name if vm.runtime.host else None,
                'datastore': vm.datastore[0].name if vm.datastore else None,
                'folder': vm.parent._moId if vm.parent else None}


    # ------------------------------------------------------------------------------------------ infrastructure
    def datacenters(self) -> list:
        return self.view(vim.Datacenter)

    def networks(self, dc=None) -> list[dict]:
        """Réseaux : vSwitch standard par hôte (uplinks, MTU, teaming), vDS (uplinks, MTU, LACP), groupes de ports
        (VLAN, trunk, sécurité) et interfaces VMkernel (services)."""
        out = []
        hosts = self.view(vim.HostSystem, dc or None)
        for h in hosts:
            try:
                cfg = h.config.network
            except (AttributeError, vmodl.fault.ManagedObjectNotFound):
                continue
            if not cfg:
                continue
            for sw in cfg.vswitch or []:
                pol = sw.spec.policy
                team = pol.nicTeaming if pol else None
                out.append({'kind': 'vswitch', 'ref': f'{h._moId}/{sw.name}', 'name': sw.name, 'host': h.name,
                            'mtu': sw.mtu, 'uplinks': [p.split('-')[-1] for p in (sw.pnic or [])],
                            'teaming': team.policy if team else None, 'parent': None})
            nvm = {n.name: len(n.vm) for n in h.network if not isinstance(n, vim.dvs.DistributedVirtualPortgroup)}
            for pg in cfg.portgroup or []:
                sec = pg.computedPolicy.security if pg.computedPolicy else None
                out.append({'kind': 'portgroup', 'ref': f'{h._moId}/{pg.spec.name}', 'name': pg.spec.name,
                            'host': h.name, 'vlan': pg.spec.vlanId, 'trunk': pg.spec.vlanId == 4095,
                            'parent': f'{h._moId}/{pg.spec.vswitchName}',
                            'vms': nvm.get(pg.spec.name, 0),
                            'security': {'promiscuous': bool(sec and sec.allowPromiscuous),
                                         'mac_changes': bool(sec and sec.macChanges),
                                         'forged': bool(sec and sec.forgedTransmits)}})
            for vnic in cfg.vnic or []:
                out.append({'kind': 'vmkernel', 'ref': f'{h._moId}/{vnic.device}', 'name': vnic.device,
                            'host': h.name, 'portgroup': vnic.portgroup, 'ip': vnic.spec.ip.ipAddress,
                            'mtu': vnic.spec.mtu, 'parent': f'{h._moId}/{vnic.portgroup}' if vnic.portgroup else None})
        for dvs in self.view(vim.DistributedVirtualSwitch, dc or None):
            c = dvs.config
            lacp = getattr(c, 'lacpGroupConfig', None) or []
            out.append({'kind': 'vds', 'ref': dvs._moId, 'name': dvs.name, 'mtu': getattr(c, 'maxMtu', 1500),
                        'uplinks': list(c.uplinkPortPolicy.uplinkPortName or []), 'lacp': bool(lacp), 'parent': None,
                        'hosts': [m.config.host.name for m in c.host or [] if m.config.host]})
            for pg in dvs.portgroup:
                pc = pg.config
                if pc.uplink:
                    continue
                vl = pc.defaultPortConfig.vlan
                vlan, trunk = 0, False
                if isinstance(vl, vim.dvs.VmwareDistributedVirtualSwitch.VlanIdSpec):
                    vlan = vl.vlanId
                elif isinstance(vl, vim.dvs.VmwareDistributedVirtualSwitch.TrunkVlanSpec):
                    trunk = True
                    vlan = [(r.start, r.end) for r in vl.vlanId]
                elif isinstance(vl, vim.dvs.VmwareDistributedVirtualSwitch.PvlanSpec):
                    vlan = {'pvlan': vl.pvlanId}
                out.append({'kind': 'dvportgroup', 'ref': pg._moId, 'name': pg.name, 'vlan': vlan, 'trunk': trunk,
                            'parent': dvs._moId, 'vms': len(pg.vm)})
        for n in self.view(vim.Network, dc or None):
            if type(n).__name__.endswith('OpaqueNetwork'):
                out.append({'kind': 'nsx', 'ref': n._moId, 'name': n.name, 'parent': None, 'vms': len(n.vm),
                            'note': 'segment NSX : non transposable automatiquement'})
        return out

    def folder_tree(self) -> list[dict]:
        """Dossiers de VM (arborescence) par centre de données."""
        out = []
        for dc in self.view(vim.Datacenter):
            out.append({'ref': dc.vmFolder._moId, 'name': dc.name, 'kind': 'datacenter', 'parent': None,
                        'path': dc.name})

            def walk(f, path):
                for ch in f.childEntity:
                    if isinstance(ch, vim.Folder):
                        p = f'{path}/{ch.name}'
                        out.append({'ref': ch._moId, 'name': ch.name, 'kind': 'folder', 'parent': f._moId,
                                    'path': p, 'vms': sum(1 for x in ch.childEntity
                                                          if isinstance(x, vim.VirtualMachine))})
                        walk(ch, p)
            walk(dc.vmFolder, dc.name)
        return out

    def resource_pools(self) -> list[dict]:
        def alloc(a):
            if not a:
                return None
            return {'reservation': a.reservation, 'limit': a.limit, 'expandable': bool(a.expandableReservation),
                    'shares': a.shares.level if a.shares else None, 'shares_value': a.shares.shares if a.shares else None}
        out = []
        for rp in self.view(vim.ResourcePool):
            if isinstance(rp, vim.VirtualApp):
                continue
            owner = rp.owner
            root = rp.parent == owner
            out.append({'ref': rp._moId, 'name': owner.name if root else rp.name, 'root': root,
                        'parent': None if root else rp.parent._moId, 'owner': owner.name,
                        'cpu': alloc(rp.config.cpuAllocation), 'memory': alloc(rp.config.memoryAllocation),
                        'vms': len(rp.vm)})
        return out

    def datastores(self) -> list[dict]:
        out = []
        for ds in self.view(vim.Datastore):
            sm = ds.summary
            info = ds.info
            extra = {}
            if isinstance(info, vim.host.NasDatastoreInfo):
                extra = {'server': info.nas.remoteHost, 'export': info.nas.remotePath, 'nfs': info.nas.type}
            elif isinstance(info, vim.host.VmfsDatastoreInfo):
                extra = {'extents': [e.diskName for e in info.vmfs.extent], 'vmfs': info.vmfs.majorVersion,
                         'local': not info.vmfs.local is False}
            out.append({'ref': ds._moId, 'name': ds.name, 'type': sm.type, 'capacity': sm.capacity,
                        'free': sm.freeSpace, 'hosts': [m.key.name for m in ds.host], 'vms': len(ds.vm), **extra})
        return out

    # ------------------------------------------------------------------------------------------ VM source
    def power_on(self, vm):
        self.wait(vm.PowerOnVM_Task(), f'démarrage de {vm.name}')

    def power_off(self, vm):
        if vm.runtime.powerState == 'poweredOn':
            self.wait(vm.PowerOffVM_Task(), f'arrêt de {vm.name}')

    def shutdown_guest(self, vm, timeout: int = 600, force: bool = False, log=print) -> float:
        """Arrêt propre de l'invité par les VMware Tools ; renvoie la durée (s). Arrêt forcé seulement si permis."""
        t0 = time.time()
        if vm.runtime.powerState != 'poweredOn':
            return 0.0
        try:
            vm.ShutdownGuest()
        except vim.fault.ToolsUnavailable:
            if not force:
                raise VsphereError(f'{vm.name} : VMware Tools absents, arrêt propre impossible')
            log('VMware Tools absents : arrêt forcé (politique du plan)')
            self.power_off(vm)
        while vm.runtime.powerState != 'poweredOff':
            if time.time() - t0 > timeout:
                if not force:
                    raise VsphereError(f'{vm.name} : arrêt propre non terminé après {timeout} s')
                log(f'arrêt propre non terminé après {timeout} s : arrêt forcé (politique du plan)')
                self.power_off(vm)
            time.sleep(1)
        return time.time() - t0

    def nics(self, vm) -> list:
        return [d for d in vm.config.hardware.device if isinstance(d, vim.vm.device.VirtualEthernetCard)]

    def set_nics_connected(self, vm, connected: bool):
        """Cartes réseau connectées (ou non) au démarrage ; une source basculée n'a plus de carte connectée."""
        ch = []
        for d in self.nics(vm):
            d.connectable = vim.vm.device.VirtualDevice.ConnectInfo(
                startConnected=connected, connected=connected if vm.runtime.powerState == 'poweredOn' else False,
                allowGuestControl=True)
            ch.append(vim.vm.device.VirtualDeviceSpec(operation='edit', device=d))
        if ch:
            self.wait(vm.ReconfigVM_Task(vim.vm.ConfigSpec(deviceChange=ch)), 'cartes réseau')

    def set_annotation(self, vm, text: str):
        self.wait(vm.ReconfigVM_Task(vim.vm.ConfigSpec(annotation=text)), 'note de la VM')

    LOCK_SOURCE = 'kigrate'

    def _soap(self, op: str, body: str) -> None:
        """Appel SOAP direct pour les méthodes d'AuthorizationManager absentes des liaisons pyVmomi (DisableMethods,
        EnableMethods : API privée de vCenter, utilisée par govmomi et les solutions de reprise). Même session.
        Enveloppe et lecture de la faute : bibliothèque commune repli.garde."""
        env = garde.enveloppe(op, self.content.authorizationManager._moId, body)
        stub = self.si._stub
        # cookie de session du compte de service : jamais envoyé à un certificat non épinglé
        r = https_epingle(f'https://{self.vc["host"]}/sdk', self.vc['thumbprint'], 'POST', body=env.encode(),
                          timeout=60, headers={'Content-Type': 'text/xml; charset=utf-8', 'Cookie': stub.cookie,
                                               'SOAPAction': stub.versionId})
        err = garde.faute(r.status_code, r.text)
        if err:
            raise VsphereError(f'{op} : {err}')

    def block_power_on(self, vm, reason: str) -> bool:
        """Verrou de démarrage : vCenter refuse PowerOnVM_Task sur la VM (AuthorizationManager.DisableMethods,
        privilège Global.Disable). Renvoie False si le compte n'a pas le privilège (les autres protections restent :
        cartes déconnectées, note, contrôle de kigrate avant tout démarrage)."""
        try:
            self._soap('DisableMethods', garde.corps_bloquer(vm._moId, reason, self.LOCK_SOURCE))
        except VsphereError as e:
            if garde.sans_droit(str(e)):
                return False
            raise
        return self.power_on_blocked(vm)

    def allow_power_on(self, vm) -> bool:
        try:
            self._soap('EnableMethods', garde.corps_autoriser(vm._moId, self.LOCK_SOURCE))
        except VsphereError:
            return False
        return not self.power_on_blocked(vm)

    def power_on_blocked(self, vm) -> bool:
        return garde.bloquee(vm.disabledMethod)

    # ------------------------------------------------------------------------------------------ cible vSphere
    def create_folder(self, parent_ref: str, name: str) -> str:
        parent = self.by_moid(vim.Folder, parent_ref)
        for ch in parent.childEntity:
            if isinstance(ch, vim.Folder) and ch.name == name:
                return ch._moId
        return parent.CreateFolder(name)._moId

    def create_resource_pool(self, parent_ref: str, name: str, cpu: dict | None, memory: dict | None) -> str:
        parent = self.by_moid(vim.ResourcePool, parent_ref)
        for ch in parent.resourcePool:
            if ch.name == name:
                return ch._moId

        def alloc(a):
            a = a or {}
            lvl = a.get('shares') or 'normal'
            return vim.ResourceAllocationInfo(
                reservation=int(a.get('reservation') or 0), limit=int(a.get('limit') if a.get('limit') is not None else -1),
                expandableReservation=bool(a.get('expandable', True)),
                shares=vim.SharesInfo(level=lvl, shares=int(a.get('shares_value') or 0)))
        return parent.CreateResourcePool(name, vim.ResourceConfigSpec(cpuAllocation=alloc(cpu),
                                                                       memoryAllocation=alloc(memory)))._moId

    def create_portgroup(self, host_ref: str, vswitch: str, name: str, vlan: int):
        h = self.by_moid(vim.HostSystem, host_ref)
        ns = h.configManager.networkSystem
        if any(p.spec.name == name for p in ns.networkInfo.portgroup):
            return
        ns.AddPortGroup(portgrp=vim.host.PortGroup.Specification(name=name, vlanId=int(vlan), vswitchName=vswitch,
                                                                 policy=vim.host.NetworkPolicy()))

    # ------------------------------------------------------------------------------------------ entre vCenter
    def relocate_cross_vc(self, vm, dst: dict, dst_password: str, dst_thumbprint_sha1: str, host_ref: str,
                          pool_ref: str, ds_ref: str, folder_ref: str, nic_networks: list[dict], log=print, progress=None):
        """Migration à chaud (vMotion entre vCenter, « Advanced Cross vCenter vMotion ») : RelocateVM_Task avec un
        ServiceLocator vers le vCenter cible ; les cartes gardent leur MAC, leurs réseaux suivent la correspondance."""
        creds = vim.ServiceLocatorNamePassword(username=dst['username'], password=dst_password)
        loc = vim.ServiceLocator(instanceUuid=dst['instance_uuid'], url=f'https://{dst["host"]}:443',
                                 credential=creds, sslThumbprint=dst_thumbprint_sha1)
        changes = []
        for d, n in zip(self.nics(vm), nic_networks):
            if n.get('dvs_uuid'):
                d.backing = vim.vm.device.VirtualEthernetCard.DistributedVirtualPortBackingInfo(
                    port=vim.dvs.PortConnection(portgroupKey=n['portgroup_key'], switchUuid=n['dvs_uuid']))
            else:
                d.backing = vim.vm.device.VirtualEthernetCard.NetworkBackingInfo(
                    deviceName=n['name'], network=vim.Network(n['ref'], None))
            changes.append(vim.vm.device.VirtualDeviceSpec(operation='edit', device=d))
        spec = vim.vm.RelocateSpec(service=loc, host=vim.HostSystem(host_ref, None),
                                   pool=vim.ResourcePool(pool_ref, None), datastore=vim.Datastore(ds_ref, None),
                                   folder=vim.Folder(folder_ref, None), deviceChange=changes)
        log(f'vMotion vers {dst["host"]} lancé')
        return self.wait(vm.RelocateVM_Task(spec=spec, priority='highPriority'), 'vMotion entre vCenter',
                         timeout=6 * 3600, progress=progress)

    # ------------------------------------------------------------------------------------------ invité
    def guest_auth(self, user: str, password: str):
        return vim.vm.guest.NamePasswordAuthentication(username=user, password=password, interactiveSession=False)

    def guest_upload(self, vm, auth, path: str, data: bytes, overwrite: bool = True):
        fm = self.content.guestOperationsManager.fileManager
        url = fm.InitiateFileTransferToGuest(vm, auth, path, vim.vm.guest.FileManager.FileAttributes(),
                                             len(data), overwrite)
        hote = vm.runtime.host
        url = url.replace('://*', f'://{hote.name}')
        r = https_epingle(url, empreinte_hote(hote), 'PUT', body=data, duree=3600,
                          headers={'Content-Length': str(len(data))}, timeout=600)
        if r.status_code not in (200, 201):
            raise VsphereError(f'envoi vers l\'invité refusé ({r.status_code})')

    def guest_journal(self, vm, auth, path: str, garde: int) -> tuple[bytes, int, bool]:
        """garde derniers octets d'un fichier de l'invité, octets lus, lu jusqu'au bout. 16 Mio et dix minutes au plus."""
        fm = self.content.guestOperationsManager.fileManager
        info = fm.InitiateFileTransferFromGuest(vm, auth, path)
        hote = vm.runtime.host
        url = info.url.replace('://*', f'://{hote.name}')
        r = https_epingle(url, empreinte_hote(hote), timeout=60, limite=JOURNAL_MAX, fin=garde, duree=600)
        if r.status_code != 200:
            raise VsphereError(f'lecture depuis l\'invité refusée ({r.status_code})')
        return r.content, r.lus, r.entier

    def guest_run(self, vm, auth, program: str, args: str, timeout: int = 600) -> int:
        pm = self.content.guestOperationsManager.processManager
        pid = pm.StartProgramInGuest(vm, auth, vim.vm.guest.ProcessManager.ProgramSpec(programPath=program,
                                                                                      arguments=args))
        t0 = time.time()
        while time.time() - t0 < timeout:
            p = pm.ListProcessesInGuest(vm, auth, [pid])
            if p and p[0].endTime:
                return p[0].exitCode
            time.sleep(1)
        raise VsphereError(f'commande invitée {program} : délai dépassé')


def b64(s: bytes) -> str:
    return base64.b64encode(s).decode()


def dumps(o) -> str:
    return json.dumps(o, ensure_ascii=False, default=str)
