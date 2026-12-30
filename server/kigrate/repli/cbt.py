# SPDX-License-Identifier: AGPL-3.0-or-later
"""Suivi des blocs modifiés de vSphere (Changed Block Tracking).

Références (vSphere Web Services API, VirtualMachine.QueryChangedDiskAreas ; VDDK Programming Guide, « Changed
Block Tracking on Virtual Disks ») :
- l'intervalle va du changeId donné (relevé sur le disque d'un snapshot précédent) au snapshot passé en paramètre ;
- la réponse (DiskChangeInfo) couvre [startOffset, startOffset + length) : on rappelle avec le décalage suivant
  jusqu'à la fin du disque ; elle peut contenir des faux positifs, jamais d'oubli ;
- changeId « * » : zones allouées du disque (première copie) ;
- un changeId a la forme <UUID>/<n> : si l'UUID change (suivi réinitialisé, disque déplacé hors vSphere…), les
  identifiants antérieurs ne valent plus et une copie complète s'impose."""
from __future__ import annotations

import re

# forme <UUID de suivi>/<compteur> ; l'UUID peut être écrit en octets séparés par des espaces (« 52 b5 … 6d 5b-a9 … »,
# forme courante dans les relevés de changeId) : espaces ignorés à la comparaison
_CID = re.compile(r'^([0-9a-fA-F][0-9a-fA-F -]{6,94}[0-9a-fA-F])/(\d+)$')


def zones_modifiees(vm, snap, disk_key: int, capacity: int, change_id: str) -> list[list[int]]:
    """Zones modifiées depuis change_id (« * » : zones allouées du disque), contiguës fusionnées."""
    out: list[list[int]] = []
    off = 0
    while off < capacity:
        info = vm.QueryChangedDiskAreas(snapshot=snap, deviceKey=disk_key, startOffset=off, changeId=change_id)
        for a in info.changedArea or []:
            if out and out[-1][0] + out[-1][1] == a.start:
                out[-1][1] += a.length
            else:
                out.append([a.start, a.length])
        nxt = info.startOffset + info.length
        if nxt <= off:
            break
        off = nxt
    return out


def changeid_suit(ancien: str | None, nouveau: str | None) -> bool:
    """Vrai si `ancien` peut servir de point de départ pour le disque dont le changeId actuel est `nouveau` (même
    UUID de suivi, compteur qui n'a pas reculé). Faux : copie complète (ou « * ») requise."""
    if not ancien or not nouveau or ancien == '*':
        return False
    a, b = _CID.match(ancien), _CID.match(nouveau)
    if not a or not b:
        return False
    ua, ub = (x.group(1).replace(' ', '').lower() for x in (a, b))
    return ua == ub and int(b.group(2)) >= int(a.group(2))


def disques_snapshot(snap, erreur=RuntimeError) -> list[dict]:
    """Disques d'un snapshot : clé, libellé, capacité, fichier, datastore, changeId. RDM et disques indépendants
    refusés (le snapshot ne les gèle pas)."""
    from pyVmomi import vim
    out = []
    for d in snap.config.hardware.device:
        if isinstance(d, vim.vm.device.VirtualDisk):
            b = d.backing
            if not isinstance(b, (vim.vm.device.VirtualDisk.FlatVer2BackingInfo,
                                  vim.vm.device.VirtualDisk.SeSparseBackingInfo,
                                  vim.vm.device.VirtualDisk.SparseVer2BackingInfo)):
                raise erreur(f'{d.deviceInfo.label} : type de disque non pris en charge '
                             f'({type(b).__name__} ; RDM et disques indépendants exclus)')
            if getattr(b, 'diskMode', 'persistent') not in ('persistent',):
                raise erreur(f'{d.deviceInfo.label} : disque indépendant ({b.diskMode}), non pris en charge')
            out.append({'key': d.key, 'label': d.deviceInfo.label, 'capacity': d.capacityInBytes,
                        'file': b.fileName, 'datastore': b.datastore, 'change_id': getattr(b, 'changeId', None),
                        'controller_key': d.controllerKey, 'unit': d.unitNumber,
                        'thin': bool(getattr(b, 'thinProvisioned', False)), 'uuid': getattr(b, 'uuid', None),
                        'parent': b.parent.fileName if getattr(b, 'parent', None) else None})
    return out


def activer_cbt(vm, wait, log, nom: str) -> bool:
    """Active le suivi des blocs modifiés ; renvoie True s'il vient d'être activé. VM allumée : le suivi ne prend
    effet qu'au prochain « stun » de la VM, d'où un snapshot créé puis supprimé (nommé `nom`)."""
    from pyVmomi import vim
    if vm.config.changeTrackingEnabled:
        return False
    wait(vm.ReconfigVM_Task(vim.vm.ConfigSpec(changeTrackingEnabled=True)), 'activation du CBT')
    log('suivi des blocs modifiés (CBT) activé')
    if vm.runtime.powerState == 'poweredOn':
        s = wait(vm.CreateSnapshot_Task(name=nom, description='activation du CBT', memory=False, quiesce=False),
                 'snapshot d\'activation du CBT')
        wait(s.RemoveSnapshot_Task(removeChildren=False), 'suppression du snapshot d\'activation')
    return True
