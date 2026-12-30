"""Accès aux disques vSphere par « hot-add », sans VDDK.

Pendant la réplication, le disque gelé par le snapshot (fichier de base, ouvert en lecture seule par la VM) est
rattaché à l'appliance kigrate en mode « independent_nonpersistent » sur son second contrôleur SCSI paravirtuel :
ESXi l'ouvre en lecture seule et dirige les éventuelles écritures vers un journal temporaire, effacé au
détachement. Le disque est vu par Linux comme /dev/disk/by-id/wwn-0x<uuid du disque> (disk.EnableUUID=TRUE sur
l'appliance) et lu par le moteur, zone modifiée par zone modifiée (CBT). Le détachement ne supprime aucun fichier.

Prérequis : l'appliance tourne sur un hôte qui voit le datastore de la VM (comme le mode hot-add des proxys de
sauvegarde du marché). La lecture HTTP /folder des fichiers -flat ne convient pas : le fichier de base est verrouillé
par la VM allumée (HTTP 500)."""
from __future__ import annotations

import glob
import os
import subprocess
import threading
import time

from pyVmomi import vim

from . import config

HOTADD_BUS = 1
_lock = threading.Lock()


class HotAddError(RuntimeError):
    pass


def _dmi_uuids() -> list[str]:
    """UUID BIOS de l'appliance, sous les deux écritures possibles (SMBIOS < 2.6 : trois premiers champs inversés)."""
    forced = os.environ.get('KIGRATE_SELF_UUID')
    if forced:
        return [forced]
    from . import config
    if config.CONTENEUR:
        # un conteneur n'est pas une VM : l'UUID lu serait celui de l'hôte Docker, dont les disques ne sont pas à nous
        raise HotAddError('hot-add indisponible dans l\'image Docker : réplication par l\'appliance (OVA)')
    try:
        u = open('/sys/class/dmi/id/product_uuid').read().strip().lower()
    except OSError:
        raise HotAddError('UUID de l\'appliance illisible (/sys/class/dmi/id/product_uuid)') from None
    p = u.split('-')
    sw = '-'.join([bytes.fromhex(p[0])[::-1].hex(), bytes.fromhex(p[1])[::-1].hex(),
                   bytes.fromhex(p[2])[::-1].hex(), p[3], p[4]])
    return [u, sw]


def self_vm(conn):
    for u in _dmi_uuids():
        vm = conn.content.searchIndex.FindByUuid(None, u, True, False)
        if vm:
            return vm
    raise HotAddError('VM de l\'appliance introuvable dans vCenter (UUID BIOS)')


def _controller(conn, appliance):
    for d in appliance.config.hardware.device:
        if isinstance(d, vim.vm.device.ParaVirtualSCSIController) and d.busNumber == HOTADD_BUS:
            return d
    spec = vim.vm.device.VirtualDeviceSpec(operation='add', device=vim.vm.device.ParaVirtualSCSIController(
        key=-200, busNumber=HOTADD_BUS, sharedBus='noSharing'))
    conn.wait(appliance.ReconfigVM_Task(vim.vm.ConfigSpec(deviceChange=[spec])), 'contrôleur SCSI de lecture')
    for d in appliance.config.hardware.device:
        if isinstance(d, vim.vm.device.ParaVirtualSCSIController) and d.busNumber == HOTADD_BUS:
            return d
    raise HotAddError('contrôleur SCSI de lecture absent')


def _rescan():
    for h in glob.glob('/sys/class/scsi_host/host*/scan'):
        try:
            with open(h, 'w') as f:
                f.write('- - -')
        except OSError:
            pass


def _byid(uuid: str) -> str:
    return '/dev/disk/by-id/wwn-0x' + uuid.replace('-', '').replace(' ', '').lower()


ETIQUETTE_APPLIANCE = 'KIGRATE-'      # partitions du système immuable (ESP, CONF, DATA) : SOCLE_LABEL + suffixe


def _etiquettes(dev: str) -> set[str]:
    """Étiquettes de système de fichiers et noms de partitions GPT du disque rattaché et de ses partitions."""
    if config.SIMULATION:
        return set()
    try:
        p = subprocess.run(['lsblk', '-n', '-r', '-o', 'LABEL,PARTLABEL', dev], capture_output=True, text=True,
                           timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return set()
    return {x.replace('\\x20', ' ') for x in p.stdout.split() if x}


def attach(conn, appliance, disk: dict, log, writable: bool = False) -> dict:
    """Rattache le disque gelé en lecture (mode « independent_nonpersistent ») ou, pour la réplication inverse,
    le disque d'une VM source éteinte en écriture (mode « persistent ») ; renvoie {device, key, path}."""
    if not disk.get('uuid'):
        raise HotAddError(f'{disk["label"]} : UUID de disque absent')
    if not any(o.key == 'disk.EnableUUID' and str(o.value).upper() == 'TRUE' for o in appliance.config.extraConfig or []):
        raise HotAddError('disk.EnableUUID=TRUE absent de la configuration de l\'appliance : Linux ne verrait pas '
                          'l\'identifiant des disques rattachés (paramètre posé par l\'OVA ; à ajouter, appliance '
                          'éteinte, si elle a été construite autrement)')
    path = _byid(disk['uuid'])
    if os.path.exists(path):
        raise HotAddError(f'{disk["label"]} : un disque de même UUID est déjà rattaché à l\'appliance ({path})')
    ds = disk['datastore']
    if ds is not None and ds not in appliance.runtime.host.datastore:
        raise HotAddError(f'{disk["label"]} : le datastore {ds.name} n\'est pas visible de l\'hôte de l\'appliance '
                          f'({appliance.runtime.host.name}) ; déployer l\'appliance sur un hôte qui le voit')
    with _lock:
        ctrl = _controller(conn, appliance)
        used = {d.unitNumber for d in appliance.config.hardware.device
                if getattr(d, 'controllerKey', None) == ctrl.key}
        free = [u for u in range(16) if u != 7 and u not in used]
        if not free:
            raise HotAddError('plus de place sur le contrôleur de lecture de l\'appliance')
        dev = vim.vm.device.VirtualDisk(
            key=-300, controllerKey=ctrl.key, unitNumber=free[0],
            backing=vim.vm.device.VirtualDisk.FlatVer2BackingInfo(fileName=disk['file'], datastore=disk['datastore'],
                                                                  diskMode='persistent' if writable else 'independent_nonpersistent'))
        conn.wait(appliance.ReconfigVM_Task(vim.vm.ConfigSpec(deviceChange=[
            vim.vm.device.VirtualDeviceSpec(operation='add', device=dev)])), f'rattachement de {disk["label"]}')
        added = next((d for d in appliance.config.hardware.device if isinstance(d, vim.vm.device.VirtualDisk)
                      and d.controllerKey == ctrl.key and d.unitNumber == free[0]), None)
        if not added:
            raise HotAddError('disque rattaché introuvable dans la configuration de l\'appliance')
    info = {'key': added.key, 'path': path, 'label': disk['label']}
    t0 = time.time()
    while not os.path.exists(path):
        if time.time() - t0 > 60:
            detach(conn, appliance, info, log)
            raise HotAddError(f'{disk["label"]} rattaché mais non vu par Linux ({path})')
        _rescan()
        time.sleep(1)
    info['device'] = os.path.realpath(path)
    etiquettes = _etiquettes(info['device'])
    if any(e.startswith(ETIQUETTE_APPLIANCE) for e in etiquettes):
        detach(conn, appliance, info, log)
        raise HotAddError(f'{disk["label"]} : disque d\'une appliance kigrate (étiquettes {", ".join(sorted(etiquettes))}) : '
                          'refusé (même disposition que le disque de cette appliance)')
    log(f'{disk["label"]} rattaché à l\'appliance en {"écriture" if writable else "lecture"} ({info["device"]})')
    return info


def detach(conn, appliance, info: dict, log):
    dev = info.get('device')
    if dev and not config.SIMULATION:
        name = os.path.basename(dev)
        try:
            with open(f'/sys/block/{name}/device/delete', 'w') as f:
                f.write('1')
        except OSError:
            pass
    appliance = conn.by_moid(vim.VirtualMachine, appliance._moId)
    d = next((x for x in appliance.config.hardware.device if x.key == info['key']), None)
    if d:
        with _lock:
            conn.wait(appliance.ReconfigVM_Task(vim.vm.ConfigSpec(deviceChange=[
                vim.vm.device.VirtualDeviceSpec(operation='remove', device=d)])), f'détachement de {info["label"]}')
    log(f'{info["label"]} détaché de l\'appliance')


def cleanup_leftovers(conn, log=print):
    """Disques restés rattachés au contrôleur de lecture après un arrêt brutal du service."""
    try:
        appliance = self_vm(conn)
    except HotAddError:
        return
    ctrl = next((d for d in appliance.config.hardware.device
                 if isinstance(d, vim.vm.device.ParaVirtualSCSIController) and d.busNumber == HOTADD_BUS), None)
    if not ctrl:
        return
    for d in appliance.config.hardware.device:
        if isinstance(d, vim.vm.device.VirtualDisk) and d.controllerKey == ctrl.key:
            detach(conn, appliance, {'key': d.key, 'label': d.deviceInfo.label,
                                     'device': os.path.realpath(_byid(d.backing.uuid)) if d.backing.uuid else None},
                   log)
