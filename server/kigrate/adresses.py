# SPDX-License-Identifier: AGPL-3.0-or-later
"""Adresses IP venues d'ailleurs (propriétés OVF, configuration, machine migrée) avant un fichier écrit par root ou une
commande : une zone IPv6 (« fe80::1%… ») est refusée, car ipaddress en accepte n'importe quel texte, retour à la ligne compris."""
import ipaddress
import re

MAC = re.compile(r'[0-9a-f]{2}(:[0-9a-f]{2}){5}')
CARTES = 64            # cartes, et adresses par carte, gardées au plus


def _texte(v) -> str:
    if not isinstance(v, str) or '%' in v:
        raise ValueError(f'adresse IP invalide : {v!r}'[:120])
    return v


def ip(v) -> str:
    return str(ipaddress.ip_address(_texte(v)))


def interface(v) -> ipaddress.IPv4Interface | ipaddress.IPv6Interface:
    return ipaddress.ip_interface(_texte(v))


def ipv4(v) -> str | None:
    """Adresse IPv4 normalisée, None si ce n'en est pas une."""
    try:
        return str(ipaddress.IPv4Address(_texte(v)))
    except ValueError:
        return None


def _hote(v) -> str | None:
    """Adresse qu'une machine peut porter : ni boucle locale, ni multidiffusion, ni diffusion, ni 0.0.0.0."""
    v = ipv4(v)
    a = ipaddress.IPv4Address(v) if v else None
    return v if a and not (a.is_loopback or a.is_multicast or a.is_unspecified or a.is_reserved) else None


def reseau_invite(cartes) -> list[dict]:
    """Réseau relevé dans une machine migrée, donc choisi par elle : seules les adresses (IPv4, MAC) bien formées
    sont gardées."""
    res = []
    for n in (cartes if isinstance(cartes, list) else [])[:CARTES]:
        if not isinstance(n, dict):
            continue
        l = n.get('ipv4')
        ips = [{**a, 'ip': _hote(a.get('ip')), 'prefix': a.get('prefix')} for a in (l if isinstance(l, list) else [])[:CARTES]
               if isinstance(a, dict)]
        dns = n.get('dns')
        n = {**n, 'ipv4': [a for a in ips if a['ip'] and type(a['prefix']) is int and 0 <= a['prefix'] <= 32],
             'gateway': _hote(n.get('gateway'))}
        if 'mac' in n and not (isinstance(n['mac'], str) and MAC.fullmatch(n['mac'])):
            n['mac'] = ''
        if dns is not None:
            n['dns'] = [x for x in map(ipv4, (dns if isinstance(dns, list) else [dns])[:CARTES]) if x]
        if 'name' in n:
            n['name'] = ''.join(c for c in str(n['name'])[:256] if c.isprintable())
        if 'dhcp' in n:
            n['dhcp'] = bool(n['dhcp'])
        res.append(n)
    return res
