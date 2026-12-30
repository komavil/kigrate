# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bibliothèque commune repli (partagée avec kastel) : zones, CBT par pages, flux KGR1 compatible avec l'agent de
nœud, copie locale, verrou de démarrage, automate de la réplique. Aucun vCenter : objets simulés."""
import io
import json
import os
import subprocess
import sys
from types import SimpleNamespace

import pytest

from kigrate import node_agent, transfer
from kigrate.repli import cbt, cycle, flux, garde, zones

M = 1 << 20


def test_zones_reexportees_par_transfer():
    assert transfer.merge is zones.merge and transfer.complement is zones.complement
    assert zones.split([[0, 10 * M]], 4 * M) == [[0, 4 * M], [4 * M, 4 * M], [8 * M, 2 * M]]
    assert zones.clip([[0, 10], [90, 20], [200, 5]], 100) == [[0, 10], [90, 10]]


def test_constantes_du_flux_identiques_a_l_agent():
    assert (flux.MAGIC, flux.REC.format, flux.CHUNK) == (node_agent.MAGIC, node_agent.REC.format, node_agent.CHUNK)
    assert flux.BLKZEROOUT == node_agent.BLKZEROOUT


def _disque(tmp_path, nom, taille, motifs=()):
    p = tmp_path / nom
    with open(p, 'wb') as f:
        f.truncate(taille)
        for off, data in motifs:
            f.seek(off)
            f.write(data)
    return str(p)


@pytest.mark.parametrize('compresse', [False, True])
def test_flux_encode_lu_par_l_agent_meme_empreinte(tmp_path, compresse):
    src = _disque(tmp_path, 'src', 16 * M, [(0, b'A' * M), (9 * M, os.urandom(3 * M))])
    dst = _disque(tmp_path, 'dst', 16 * M, [(5 * M, b'Z' * M)])
    buf = io.BytesIO()
    fd = os.open(src, os.O_RDONLY)
    try:
        res = flux.encode(lambda o, n: os.pread(fd, n, o), [[0, 12 * M]], buf, compress=compresse,
                          zero_extents=[[12 * M, 4 * M]])
    finally:
        os.close(fd)
    p = subprocess.run([sys.executable, node_agent.__file__, 'write', dst], input=buf.getvalue(), capture_output=True)
    assert p.returncode == 0, p.stderr
    out = json.loads(p.stdout.decode().splitlines()[-1])
    assert out['sha256'] == res['sha256'] and out['described'] == 16 * M
    assert open(src, 'rb').read() == open(dst, 'rb').read()     # zone de zéros remise à zéro (motif Z effacé)
    assert res['zero'] >= 4 * M + 4 * M


def test_flux_decode_refuse_hors_disque_et_flux_tronque():
    buf = io.BytesIO()
    flux.encode(lambda o, n: b'x' * n, [[0, 8]], buf)
    with pytest.raises(flux.FluxError, match='hors du disque'):
        flux.decode(io.BytesIO(buf.getvalue()), lambda o, d: None, lambda o, n: None, 4)
    with pytest.raises(flux.FluxError, match='tronqué'):
        flux.decode(io.BytesIO(buf.getvalue()[:-3]), lambda o, d: None, lambda o, n: None, 100)
    with pytest.raises(flux.FluxError, match='en-tête'):
        flux.decode(io.BytesIO(b'XXXX'), lambda o, d: None, lambda o, n: None, 100)


def test_copie_locale_meme_empreinte_que_le_flux(tmp_path):
    src = _disque(tmp_path, 'src', 8 * M, [(M, os.urandom(2 * M))])
    dst = _disque(tmp_path, 'dst', 8 * M, [(6 * M, b'Q' * 100)])
    buf = io.BytesIO()
    fd = os.open(src, os.O_RDONLY)
    try:
        attendu = flux.encode(lambda o, n: os.pread(fd, n, o), [[0, 4 * M]], buf, zero_extents=[[4 * M, 4 * M]])
    finally:
        os.close(fd)
    r = flux.copy_local(src, dst, [[0, 4 * M]], zero_extents=[[4 * M, 4 * M]])
    assert r['sha256'] == attendu['sha256'] and r['bytes'] == 8 * M
    assert open(src, 'rb').read() == open(dst, 'rb').read()
    assert flux.digest(dst, [[0, 4 * M]]) == flux.digest(src, [[0, 4 * M]])
    petit = _disque(tmp_path, 'petit', 2 * M)
    with pytest.raises(flux.FluxError, match='hors du disque'):
        flux.copy_local(src, petit, [[0, 4 * M]])


def test_push_par_l_agent_local(tmp_path, monkeypatch):
    """transfer.push (flux de la bibliothèque) écrit par l'agent de nœud, lancé ici en local au lieu de SSH."""
    src = _disque(tmp_path, 'src', 8 * M, [(2 * M, os.urandom(M))])
    dst = _disque(tmp_path, 'dst', 8 * M)

    def popen(host, cmd, **kw):
        args = cmd.split()
        return subprocess.Popen([sys.executable, node_agent.__file__] + args[2:], **kw)
    monkeypatch.setattr(transfer.sshnode, 'popen', popen)
    r = transfer.push(src, [[0, 8 * M]], 'noeud', dst, compress=True)
    assert r['bytes'] == 8 * M and open(src, 'rb').read() == open(dst, 'rb').read()
    out = _disque(tmp_path, 'retour', 8 * M)
    r2 = transfer.pull('noeud', dst, [[2 * M, M]], out)
    assert r2['bytes'] == M and open(out, 'rb').read()[2 * M:3 * M] == open(src, 'rb').read()[2 * M:3 * M]


def test_zones_modifiees_par_pages():
    pages = {0: ([(0, 10), (10, 5)], 0, 100), 100: ([(150, 10)], 100, 100), 200: ([], 200, 56)}
    vu = []

    class Vm:
        def QueryChangedDiskAreas(self, snapshot, deviceKey, startOffset, changeId):
            vu.append((startOffset, changeId))
            ch, so, ln = pages[startOffset]
            return SimpleNamespace(changedArea=[SimpleNamespace(start=a, length=b) for a, b in ch], startOffset=so,
                                   length=ln)
    assert cbt.zones_modifiees(Vm(), 'snap', 2000, 256, '*') == [[0, 15], [150, 10]]
    assert vu == [(0, '*'), (100, '*'), (200, '*')]


def test_changeid_suit():
    assert cbt.changeid_suit('52d12b-aa-11112222/10', '52d12b-aa-11112222/14')
    assert not cbt.changeid_suit('52d12b-aa-11112222/10', '99d12b-aa-11112222/14')     # suivi réinitialisé
    assert not cbt.changeid_suit('52d12b-aa-11112222/10', '52d12b-aa-11112222/3')
    assert not cbt.changeid_suit(None, '52d12b-aa-11112222/3') and not cbt.changeid_suit('*', '52d12b-aa-11112222/3')
    esp = '52 b5 3e 59 4b 4b 43 99-a9 64 7d 33 b3 ac 6d 5b'
    assert cbt.changeid_suit(f'{esp}/12', f'{esp}/15')                                  # octets séparés par des espaces
    assert not cbt.changeid_suit(f'{esp}/12', '52 b5 3e 59 4b 4b 43 99-a9 64 7d 33 b3 ac 6d 5c/15')


def test_garde_enveloppe_et_faute():
    e = garde.enveloppe('DisableMethods', 'AuthorizationManager', garde.corps_bloquer('vm-42', 'kastel <PCA>', 'src'))
    assert '<entity type="VirtualMachine">vm-42</entity>' in e and 'kastel &lt;PCA&gt;' in e
    assert '<method>PowerOnVM_Task</method>' in garde.corps_autoriser('vm-42', 'src')
    with pytest.raises(ValueError):
        garde.enveloppe('Destroy_Task', 'x', '')
    assert garde.faute(200, '') is None
    msg = garde.faute(500, '<faultstring>refus</faultstring><detail xsi:type="NoPermission"/>')
    assert msg == 'NoPermission refus' and garde.sans_droit(msg)
    assert garde.bloquee(['PowerOnVM_Task']) and not garde.bloquee(None)


def test_cycle_de_la_replique():
    assert cycle.suivant('sync', 'inventoriee') == 'synchro'
    assert cycle.suivant('test', 'synchro') == 'test' and cycle.suivant('test-cancel', 'test') == 'synchro'
    assert cycle.suivant('cutover', 'synchro') == 'basculee'
    assert cycle.suivant('rollback', 'basculee') == 'retour' and cycle.suivant('confirm-return', 'retour') == 'synchro'
    assert cycle.suivant('confirm', 'basculee') == 'migree'
    with pytest.raises(cycle.CycleError, match='impossible'):
        cycle.suivant('cutover', 'test')                 # jamais de bascule pendant un test
    with pytest.raises(cycle.CycleError):
        cycle.suivant('confirm', 'synchro')
    assert cycle.sens_sync('basculee') == 'inverse' and cycle.sens_sync('retour') == 'directe'
    assert cycle.allumage_permis('basculee', 'replique') and not cycle.allumage_permis('basculee', 'source')
    assert not cycle.allumage_permis('retour', 'source') and not cycle.allumage_permis('retour', 'replique')
    with pytest.raises(cycle.CycleError):
        cycle.controle_deux_cotes(True, True)
    cycle.controle_deux_cotes(True, False)


def test_agent_mandataire_ecrit_le_flux_et_refuse_un_autre_chemin(tmp_path):
    from kigrate.repli import agent
    src = _disque(tmp_path, 'src', 4 * M, [(M, os.urandom(M))])
    dst = _disque(tmp_path, 'dst', 4 * M)
    buf = io.BytesIO()
    fd = os.open(src, os.O_RDONLY)
    try:
        res = flux.encode(lambda o, n: os.pread(fd, n, o), [[0, 4 * M]], buf)
    finally:
        os.close(fd)
    out = io.StringIO()
    r = agent.cmd_write(dst, io.BytesIO(buf.getvalue()), out)
    assert r['sha256'] == res['sha256'] and open(src, 'rb').read() == open(dst, 'rb').read()
    with pytest.raises(SystemExit, match='disque refusé'):
        agent.main(['write', str(dst)])
    with pytest.raises(SystemExit, match='disque refusé'):
        agent.main(['write', '/dev/disk/by-id/wwn-0x../../sda'])
    assert agent.main(['effacer', 'x']) == 2


def test_agent_mandataire_lit_les_zones_en_flux(tmp_path):
    """Réplication inverse : l'agent lit les zones demandées et les envoie en flux KGR1, relu par decode."""
    from kigrate.repli import agent
    src = _disque(tmp_path, 'src', 4 * M, [(M, os.urandom(M)), (3 * M, os.urandom(M // 2))])
    dst = _disque(tmp_path, 'dst', 4 * M, [(0, os.urandom(M))])
    req = json.dumps({'extents': [[M, M], [3 * M, M]], 'zero': [[0, M]]}).encode() + b'\n'
    out = io.BytesIO()
    r = agent.cmd_read(src, io.BytesIO(req), out)
    fd = os.open(dst, os.O_RDWR)
    try:
        d = flux.decode(io.BytesIO(out.getvalue()), lambda o, b: flux.pwrite_all(fd, o, b),
                        lambda o, n: flux.zero_range(fd, o, n, False), 4 * M)
    finally:
        os.close(fd)
    assert d['sha256'] == r['sha256'] and open(src, 'rb').read() == open(dst, 'rb').read()
    with pytest.raises(SystemExit, match='hors du disque'):
        agent.cmd_read(src, io.BytesIO(b'{"extents": [[0, 99999999999]]}\n'), io.BytesIO())


def test_zones_a_zero_avancent_et_s_arretent(tmp_path):
    """Des To de zones libres : avancement signalé à chaque Gio, arrêt demandé pris en compte sans attendre la fin."""
    gio, vus, sortie = 1 << 30, [], io.BytesIO()
    r = flux.encode(lambda o, n: b'', [], sortie, zero_extents=[[0, 3 * gio]], progress=lambda fait, total: vus.append(fait))
    assert r['zero'] == 3 * gio and vus == [gio, 2 * gio, 3 * gio]
    with pytest.raises(flux.FluxError, match='annulé'):
        flux.encode(lambda o, n: b'', [], io.BytesIO(), zero_extents=[[0, 3 * gio]], cancel=lambda: True)
    a, b = tmp_path / 'a', tmp_path / 'b'
    for f in (a, b):
        f.write_bytes(b'\0' * 4096)
    with pytest.raises(flux.FluxError, match='annulée'):
        flux.copy_local(str(a), str(b), [], [[0, 4096]], cancel=lambda: True)
