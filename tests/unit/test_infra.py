"""Propositions de correspondances et recréation des objets sur la destination."""
from kigrate import infra, proxmox


def inv_source():
    return {'kind': 'vsphere',
            'networks': [{'kind': 'portgroup', 'name': 'VM Network', 'vlan': 0},
                         {'kind': 'portgroup', 'name': 'VM Network', 'vlan': 0},
                         {'kind': 'dvportgroup', 'name': 'pg-applis', 'vlan': 20},
                         {'kind': 'dvportgroup', 'name': 'pg-dmz', 'vlan': 30},
                         {'kind': 'network', 'name': 'opaque'}],
            'folders': [{'kind': 'folder', 'ref': 'group-v1', 'path': 'dc/applis/web'},
                        {'kind': 'datacenter', 'ref': 'dc-1', 'path': 'dc'}],
            'pools': [{'ref': 'resgroup-1', 'name': 'Resources', 'root': True},
                      {'ref': 'resgroup-2', 'name': 'production', 'root': False,
                       'cpu': {'shares': 'high'}, 'memory': {'shares': 'normal'}}]}


def inv_cible():
    return {'kind': 'proxmox', 'networks': {'bridges': [{'name': 'vmbr0'}], 'vnets': [{'vnet': 'vnet30', 'tag': 30}]},
            'pools': [{'id': 'applis-web'}]}


def test_propose():
    p = infra.propose(inv_source(), inv_cible())
    net = [x for x in p if x['kind'] == 'network']
    assert [x['src_ref'] for x in net] == ['VM Network', 'pg-applis', 'pg-dmz']          # sans doublon
    assert net[0]['dst_ref'] == 'vmbr0' and net[0]['action'] == 'map'
    assert net[1] == {'kind': 'network', 'src_ref': 'pg-applis', 'dst_ref': 'kgv20', 'action': 'create',
                      'why': 'VLAN 20 absent de la cible', 'spec': {'tag': 20, 'alias': 'pg-applis'}}
    assert net[2]['dst_ref'] == 'vnet30' and net[2]['action'] == 'map'
    f = [x for x in p if x['kind'] == 'folder']
    assert f == [{'kind': 'folder', 'src_ref': 'group-v1', 'dst_ref': 'applis-web', 'action': 'map',
                  'why': 'pool de même chemin'}]
    r = [x for x in p if x['kind'] == 'rpool']
    assert len(r) == 1 and r[0]['dst_ref'] == 'rp-production'


def test_identifiants_proxmox():
    assert infra.vnet_id(20, 'x') == 'kgv20'
    assert infra.vnet_id(None, 'Réseau Applis') == 'kgrseaua'
    assert len(infra.vnet_id(4094, 'x')) <= 8
    assert infra.pve_id('applis / web') == 'applis-web'
    assert proxmox.vm_name('exemple_kigrate-WIN-01a') == 'exemple-kigrate-win-01a'


def test_parts_cpu():
    assert infra.cpuunits_for({'cpu': {'shares': 'high'}}) == 2048
    assert infra.cpuunits_for({'cpu': {'shares': 'custom'}}) is None
    assert infra.cpuunits_for({}) is None
