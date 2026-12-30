"""Fonctions pures du moteur : adresse de sonde du réseau isolé, type d'OS Proxmox."""
import shlex

import pytest

from kigrate import adresses, checks, config, db, engine, jobs, plans, proxmox, transfer


def m(ip, prefix, gw):
    return {'target': {'network': [{'ipv4': [{'ip': ip, 'prefix': prefix}], 'gateway': gw}]}}


def test_sonde_sur_la_passerelle_de_la_vm():
    assert engine.probe_address(m('192.0.2.10', 24, '192.0.2.254')) == ('192.0.2.254/24', '192.0.2.10')


def test_sonde_sans_passerelle_dans_le_sous_reseau():
    assert engine.probe_address(m('192.0.2.10', 24, '198.51.100.1')) == ('192.0.2.254/24', '192.0.2.10')
    assert engine.probe_address(m('192.0.2.254', 24, None)) == ('192.0.2.253/24', '192.0.2.254')
    assert engine.probe_address({'target': {'network': []}}) is None


PIEGES = ['fe80::1%$(touch /tmp/x)', 'fe80::1%x;reboot', '192.0.2.10; reboot', '-f', '192.0.2.10\n', 3221225994, None, {}]


@pytest.mark.parametrize('x', PIEGES)
def test_adresse_choisie_par_la_vm_jamais_dans_une_commande(x):
    """Réseau relevé dans la VM migrée : ces adresses vont dans des commandes root du nœud Proxmox."""
    assert engine.probe_address(m(x, 64, x)) is None
    assert engine.probe_address(m('192.0.2.10', 24, x)) == ('192.0.2.254/24', '192.0.2.10')
    assert engine.probe_address(m('192.0.2.10', '24;reboot', None)) is None
    assert engine.primary_ip({**m(x, 24, None), 'options': {}}) is None
    assert engine.primary_ip({**m('192.0.2.10', 24, None), 'options': {'ip': '192.0.2.11'}}) == '192.0.2.11'
    r = adresses.reseau_invite([{'mac': '02:00:00:00:00:aa', 'ipv4': [{'ip': x, 'prefix': 24}, {'ip': '192.0.2.10', 'prefix': 24}], 'gateway': x, 'dns': [x, '192.0.2.53']}])
    assert r == [{'mac': '02:00:00:00:00:aa', 'ipv4': [{'ip': '192.0.2.10', 'prefix': 24}], 'gateway': None, 'dns': ['192.0.2.53']}]
    if x:
        with pytest.raises(ValueError):
            plans.options_vm({'ip': x})


def test_commandes_du_noeud_protegees(monkeypatch):
    vues = []
    monkeypatch.setattr(checks.sshnode, 'agent', lambda n, a, **k: vues.append(a) or '{"ok": false}')
    monkeypatch.setattr(checks.sshnode, 'popen', lambda n, a, **k: vues.append(a))
    t = checks.Isolated('pve', 'kigrate-t120')
    t.ping('x; reboot')
    t.connect('x; reboot', 443)
    assert all(shlex.split(v)[-1 if v.startswith('ping') else -2] == 'x; reboot' for v in vues) and len(vues) == 2
    pve = proxmox.Pve.__new__(proxmox.Pve)
    monkeypatch.setattr(proxmox.Pve, 'ssh', lambda s, c, **k: vues.append(c))
    with pytest.raises(ValueError):
        pve.isolated_network('kgt120', 'kigrate-t120', 'fe80::1%x;reboot/64')
    assert len(vues) == 2
    monkeypatch.setattr(proxmox.sshnode, 'ensure_agent', lambda h: None)
    pve.host = 'pve'
    pve.isolated_network('kgt120', 'kigrate-t120', '192.0.2.254/24', [("a';reboot $(x)", '192.0.2.10', 24)])
    assert "a';reboot $(x),192.0.2.10,24" in shlex.split(vues[-1])


@pytest.mark.parametrize('x', ['127.0.0.1', '224.0.0.1', '255.255.255.255', '0.0.0.0'])
def test_adresse_qu_une_machine_ne_porte_pas(x):
    assert engine.probe_address(m(x, 32, None)) is None


@pytest.mark.parametrize('x', ['02:00:00:00:00:aa,x', '02:00:00:00:00:aa\n', '\0', 5, None])
def test_mac_mal_formee_ecartee(x):
    assert adresses.reseau_invite([{'mac': x, 'ipv4': []}])[0]['mac'] == ''


def test_option_ip_d_une_version_precedente():
    """Nom ou IPv6 admis par l'API jusqu'à 0.5.1 : l'adresse relevée sert de repli."""
    assert engine.primary_ip({**m('192.0.2.10', 24, None), 'options': {'ip': 'srv.exemple.lan'}}) == '192.0.2.10'


def test_reseau_releve_mal_forme_ignore():
    """Relevé d'une version précédente ou réponse arbitraire de la machine : ignoré, jamais une erreur au retour arrière."""
    assert adresses.reseau_invite(['x', {'mac': '02:00:00:00:00:aa', 'ipv4': 'x'}, {'mac': '02:00:00:00:00:bb', 'ipv4': ['x', {'ip': '192.0.2.1', 'prefix': True}]}]) == [
        {'mac': '02:00:00:00:00:aa', 'ipv4': [], 'gateway': None}, {'mac': '02:00:00:00:00:bb', 'ipv4': [], 'gateway': None}]
    assert engine.primary_ip({'options': {}, 'target': {'network': ['x']}}) is None


@pytest.mark.parametrize('typ', ['zfspool', 'lvmthin'])
def test_noms_de_volumes_en_un_seul_mot(monkeypatch, typ):
    """Noms de stockage et de volume lus sur la plateforme : jamais un second mot ni une seconde commande."""
    vues = []
    pve = proxmox.Pve.__new__(proxmox.Pve)
    pve.host = 'pve'
    monkeypatch.setattr(proxmox.Pve, 'ssh', lambda s, c, **k: vues.append(c) or '')
    monkeypatch.setattr(proxmox.Pve, 'storage_info', lambda s, n: {'type': typ, 'pool': 'p;PIEGE', 'vgname': 'v;PIEGE'})
    pve.snapshot_volume('s', 'd;PIEGE', 'k1')
    pve.drop_snapshot('s', 'd;PIEGE', 'k1')
    pve.list_snapshots('s', 'd;PIEGE')
    pve.clone_volume('s', 'd;PIEGE', 'k1', 'n;PIEGE')
    pve.drop_clone_base('s', 'd;PIEGE', 'k1')
    pve.volume_exists('s', 'd;PIEGE')
    class S:
        pass
    s = S()
    s.pve = pve
    monkeypatch.setattr(engine.sshnode, 'agent', lambda h, a, **k: vues.append(a) or '{}')
    pve.path('s:d;PIEGE')
    engine._delta(s, {'storage': 's', 'volname': 'd;PIEGE'}, 0, 1)
    monkeypatch.setattr(transfer.sshnode, 'popen', lambda h, c, **k: vues.append(c) or (_ for _ in ()).throw(OSError()))
    for f in (lambda: transfer.push('/dev/null', [], 'pve', '/dev/x;PIEGE'), lambda: transfer.pull('pve', '/dev/x;PIEGE', [], '/dev/null')):
        with pytest.raises(OSError):
            f()
    assert len(vues) >= 8
    for v in vues:
        mots = list(shlex.shlex(v, posix=True, punctuation_chars=';'))
        assert not any(x.startswith('PIEGE') for x in mots) and any('PIEGE' in x for x in mots), v


def test_options_d_une_vm_a_l_ajout():
    assert plans.options_vm({'ip': '192.0.2.9', 'vmid': 120, 'storage': 'local-lvm', 'hooks': {}}) == {'ip': '192.0.2.9', 'vmid': 120, 'storage': 'local-lvm'}
    for mauvais in ({'storage': 'a; reboot'}, {'bridge': '$(x)'}, {'disk_bus': 'ide'}, {'vmid': '120;x'}, {'vmid': 5}, {'checks': {'tcp': [0]}}):
        with pytest.raises(ValueError):
            plans.options_vm(mauvais)


def test_ostype():
    assert engine._ostype({'guest_id': 'windows2022srvNext_64Guest'}) == 'win11'
    assert engine._ostype({'guest_id': 'windows9Server64Guest'}) == 'win10'
    assert engine._ostype({'guest_id': 'debian12_64Guest'}) == 'l26'


def test_alloc_after_pass_retire_les_zones_remises_a_zero():
    M = 1 << 20
    alloc = [[0, 10 * M], [20 * M, 10 * M]]
    # passe 1 : 4 Mio écrits, zones libérées de 5 à 25 Mio (dont 5 Mio réellement alloués de chaque côté)
    a1 = engine.alloc_after_pass(alloc, [[40 * M, 4 * M]], [[5 * M, 20 * M]], 64 * M)
    assert a1 == [[0, 5 * M], [25 * M, 5 * M], [40 * M, 4 * M]]
    # passe 2 : ZFS signale de nouveau le même trou : plus rien à remettre à zéro dans ces zones
    from kigrate import transfer
    assert transfer.intersect([[5 * M, 20 * M]], a1) == []


def test_operations_et_rapports_bornes(monkeypatch, tmp_path):
    """Seules les opérations terminées les plus anciennes partent ; une opération en attente reste, quel que soit son âge."""
    monkeypatch.setattr(config, 'DB', str(tmp_path / 'k.db'))
    db.init()
    monkeypatch.setattr(jobs, 'SESSIONS_MAX', 3)
    monkeypatch.setattr(engine, 'RAPPORTS_MAX', 3)
    kind = next(iter(jobs.KINDS))
    attente = jobs.submit(kind, 'borne', 'borne', 'test')
    for _ in range(5):
        db.x("UPDATE session SET state='terminée' WHERE id=?", (jobs.submit(kind, 'borne', 'borne', 'test'),))
    r = [x['id'] for x in db.q('SELECT id FROM session')]
    assert attente in r and len(r) <= 5
    m = {'id': 'm-borne', 'plan_id': 'p'}
    for i in range(5):
        engine.report(m, f'op{i}', True, {})
    assert {x['op'] for x in db.q("SELECT op FROM report WHERE migration_id='m-borne'")} == {'op2', 'op3', 'op4'}
