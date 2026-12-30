# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verrou de démarrage d'une VM : vCenter refuse PowerOnVM_Task tant que le verrou est posé.

AuthorizationManager.DisableMethods / EnableMethods (privilège Global.Disable) ne sont pas dans les liaisons
pyVmomi : appel SOAP direct sur la même session (comme govmomi et les solutions de reprise). Fonctions pures ici
(enveloppe, corps, lecture de la faute) ; l'envoi HTTP reste dans l'appli (sa session, son épinglage TLS)."""
from __future__ import annotations

import re
from xml.sax.saxutils import escape

METHODE = 'PowerOnVM_Task'


def enveloppe(op: str, authmgr_moid: str, corps: str) -> str:
    if op not in ('DisableMethods', 'EnableMethods'):
        raise ValueError('opération : DisableMethods ou EnableMethods')
    return ('<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv='
            '"http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            f'<soapenv:Body><{op} xmlns="urn:vim25"><_this type="AuthorizationManager">'
            f'{escape(authmgr_moid)}</_this>{corps}</{op}></soapenv:Body></soapenv:Envelope>')


def corps_bloquer(vm_moid: str, motif: str, source: str) -> str:
    return (f'<entity type="VirtualMachine">{escape(vm_moid)}</entity>'
            f'<method><method>{METHODE}</method><reasonId>{escape(motif[:200])}</reasonId></method>'
            f'<sourceId>{escape(source)}</sourceId>')


def corps_autoriser(vm_moid: str, source: str) -> str:
    return (f'<entity type="VirtualMachine">{escape(vm_moid)}</entity>'
            f'<method>{METHODE}</method><sourceId>{escape(source)}</sourceId>')


def faute(status: int, texte: str) -> str | None:
    """None si l'appel a réussi, sinon « <type de faute> <message> »."""
    if status == 200:
        return None
    f = re.search(r'<faultstring>(.*?)</faultstring>', texte, re.S)
    k = re.search(r'xsi:type="(\w+)"', texte)
    return f'{k.group(1) if k else status} {f.group(1).strip() if f else texte[:200]}'


def sans_droit(message: str) -> bool:
    """Faute due au privilège manquant (Global.Disable) : le verrou n'est pas posé, les autres protections restent."""
    return 'NoPermission' in message or 'SecurityError' in message


def bloquee(disabled_methods) -> bool:
    # disabledMethod : noms des méthodes refusées (PowerOnVM_Task y figure aussi quand la VM est allumée)
    return METHODE in (disabled_methods or [])
