# SPDX-License-Identifier: AGPL-3.0-or-later
"""Revue de sécurité de repli 1.2.0 (2026-12-28) : un test par correction. Flux d'un pair non fiable borné (bombe
zlib, enregistrement géant, zone non demandée), copie locale en mode exclusif, agent du mandataire (zones validées,
fichiers propriété de root, étiquettes d'appliance), empreinte contrôlée à la réception (transfer.pull), connexion
HTTPS épinglée avant tout envoi (vsphere.https_epingle). Aucun vCenter, aucun nœud : tout est local."""
import io
import os
import stat
import struct
import subprocess
import sys
import threading
import zlib
from contextlib import nullcontext
from types import SimpleNamespace

import pytest
from test_secrets_et_bornes import certificat, serveur  # noqa: F401 - serveurs TLS locaux

from kigrate import transfer, vsphere
from kigrate.repli import agent, flux

M = 1 << 20


def _flux(*recs, total=None):
    b = io.BytesIO()
    b.write(flux.MAGIC)
    n = 0
    for r in recs:
        b.write(r[0])
        n += r[1]
    b.write(flux.REC.pack(0, 0, 0) + struct.pack('>Q', n if total is None else total))
    b.seek(0)
    return b


def _decode(b, size=64 * M, attendues=None):
    ecrit = []
    return flux.decode(b, lambda o, d: ecrit.append((o, len(d))), lambda o, n: None, size,
                       attendues=attendues), ecrit


def test_bombe_zlib_refusee_sans_tout_decompresser():
    """K2 / O4 : 4 Mio annoncés, bloc qui se décompresse en 1 Gio : sortie bornée à la taille annoncée, refus."""
    bombe = zlib.compress(bytes(256 * M), 9)
    rec = flux.REC.pack(2, 0, 4 * M) + struct.pack('>I', len(bombe)) + bombe
    with pytest.raises(flux.FluxError, match='taille inattendue'):
        _decode(_flux((rec, 4 * M)))


def test_enregistrement_plus_grand_qu_un_bloc_refuse():
    """K2 : type 1 de 4 Gio annoncé (allocation géante) et bloc compressé trop long : refusés avant lecture."""
    with pytest.raises(flux.FluxError, match='taille refusée'):
        _decode(_flux((flux.REC.pack(1, 0, (1 << 32) - 1), 0)), size=1 << 40)
    rec = flux.REC.pack(2, 0, M) + struct.pack('>I', flux.CLEN_MAX + 1)
    with pytest.raises(flux.FluxError, match='taille refusée'):
        _decode(_flux((rec, M)))


def test_zone_non_demandee_refusee():
    """O4 : un pair qui écrit le secteur 0 alors que seule [1 Mio, 1 Mio + 4 Kio) était demandée est refusé."""
    data = os.urandom(4096)
    rec = flux.REC.pack(1, 0, 4096) + data
    with pytest.raises(flux.FluxError, match='non demandée'):
        _decode(_flux((rec, 4096)), attendues=[[M, 4096]])
    rec = flux.REC.pack(1, M, 4096) + data
    res, ecrit = _decode(_flux((rec, 4096)), attendues=[[M, 4096]])
    assert ecrit == [(M, 4096)] and res['bytes'] == 4096


def test_copie_locale_ouvre_la_destination_en_exclusif(monkeypatch, tmp_path):
    """S-6 : disque bloc de destination ouvert avec O_EXCL (monté, LVM, RAID → EBUSY)."""
    src, dst = tmp_path / 's', tmp_path / 'd'
    src.write_bytes(os.urandom(M))
    dst.write_bytes(bytes(M))
    vus = []
    ouvrir = os.open

    def espion(p, fl, *a):
        vus.append((str(p), fl))
        return ouvrir(p, fl, *a)
    monkeypatch.setattr(flux.os, 'open', espion)
    monkeypatch.setattr(flux.stat, 'S_ISBLK', lambda m: True)
    monkeypatch.setattr(flux, 'size_of', lambda fd: M)
    monkeypatch.setattr(flux, 'zero_range', lambda fd, o, n, b: None)
    flux.copy_local(str(src), str(dst), [[0, M]])
    assert any(p == str(dst) and fl & os.O_EXCL for p, fl in vus)


def test_agent_zones_validees():
    """K5 : zones non entières, négatives, hors du disque ou trop nombreuses : refus propre (pas de trace)."""
    assert agent._zones([[0, 10], [20, 5]], 100) == [[0, 10], [20, 5]]
    for bad in ([['0', 10]], [[0.5, 10]], [[0, -1]], [[90, 20]], 'x', [[0, 1, 2]], [[True, 1]]):
        with pytest.raises(SystemExit):
            agent._zones(bad, 100)


def test_agent_refuse_des_fichiers_modifiables_par_le_compte(tmp_path, monkeypatch):
    """B2 / S-7 / K4 : exécuté en root, l'agent refuse un fichier qui n'appartient pas à root ou modifiable par le
    groupe ou les autres (sinon le compte SSH deviendrait root en modifiant flux.py)."""
    f = tmp_path / 'flux.py'
    f.write_text('')
    os.chmod(f, 0o644)
    if os.geteuid() != 0:
        with pytest.raises(SystemExit, match='appartenir à root'):
            agent._proprietes_sures([str(f)])          # fichier de l'utilisateur des tests, pas de root
    os.chmod(f, 0o666)
    with pytest.raises(SystemExit, match='appartenir à root'):
        agent._proprietes_sures([str(f)])
    # propriétaire simulé : le vrai root n'est pas visible dans un espace de noms d'utilisateurs (conteneur sans privilège)
    for uid, mode, refuse in ((0, 0o644, False), (0, 0o755, False), (0, 0o664, True), (0, 0o646, True), (1000, 0o644, True)):
        vu = SimpleNamespace(st_uid=uid, st_mode=stat.S_IFREG | mode)
        with monkeypatch.context() as m, pytest.raises(SystemExit, match='appartenir à root') if refuse else nullcontext():
            m.setattr(agent.os, 'stat', lambda c, v=vu: v)
            agent._proprietes_sures(['/usr/x'])


def test_agent_refuse_un_disque_d_appliance(monkeypatch, tmp_path):
    """M4 / S-6 : disque portant les étiquettes d'une appliance du socle commun refusé en écriture par l'agent ;
    étiquettes illisibles : refus (jamais d'écriture par défaut)."""
    monkeypatch.setattr(agent.stat, 'S_ISBLK', lambda m: True)
    (tmp_path / 'x').write_bytes(bytes(4096))

    class P:
        def __init__(self, rc, out):
            self.returncode, self.stdout, self.stderr = rc, out, ''
    sorties = iter([P(0, 'KASTEL-DATA\n'), P(0, 'LABEL=KASTEL-DATA\n')])
    monkeypatch.setattr(subprocess, 'run', lambda *a, **k: next(sorties))
    with pytest.raises(SystemExit, match='appliance'):
        agent.cmd_write(str(tmp_path / 'x'), inp=io.BytesIO(b''))
    sorties = iter([P(32, ''), P(2, '')])
    with pytest.raises(SystemExit, match='illisibles'):
        agent.cmd_write(str(tmp_path / 'x'), inp=io.BytesIO(b''))


def test_pull_compare_l_empreinte_annoncee_par_le_noeud(tmp_path, monkeypatch):
    """K3 : flux bien formé mais empreinte annoncée différente (corruption, nœud menteur) : refus."""
    src = tmp_path / 'src'
    src.write_bytes(os.urandom(2 * M))
    dst = tmp_path / 'dst'
    dst.write_bytes(bytes(2 * M))
    faux = tmp_path / 'faux.py'
    faux.write_text('import sys, json\nsys.stdin.readline()\nsys.stdout.buffer.write(open(sys.argv[1], "rb").read())\n'
                    'print(json.dumps({"sha256": "0" * 64, "bytes": 1048576}), file=sys.stderr)\n')
    b = io.BytesIO()
    flux.encode(lambda o, n: open(src, 'rb').read()[o:o + n], [[0, M]], b)
    fl = tmp_path / 'flux.bin'
    fl.write_bytes(b.getvalue())
    monkeypatch.setattr(transfer.sshnode, 'popen',
                        lambda host, cmd, **kw: subprocess.Popen([sys.executable, str(faux), str(fl)], **kw))
    with pytest.raises(transfer.TransferError, match='empreinte'):
        transfer.pull('noeud', 'dev', [[0, M]], str(dst), compress=False)


def test_https_epingle_refuse_un_certificat_non_epingle(serveur, tmp_path):
    """K1 / H1 : certificat présenté différent de l'empreinte : connexion fermée, aucune requête envoyée
    (ni cookie de session ni identifiants)."""
    ctx, _ = certificat(tmp_path, 'attaquant')
    recu, fini = [], threading.Event()

    def h(c):
        try:
            with ctx.wrap_socket(c, server_side=True) as t:
                recu.append(t.recv(4096))
        finally:
            fini.set()
    port = serveur(h)
    with pytest.raises(vsphere.VsphereError, match='épinglée'):
        vsphere.https_epingle(f'https://127.0.0.1:{port}/sdk', 'AA:' * 31 + 'AA', 'POST', body=b'x',
                              headers={'Cookie': 'vmware_soap_session=secret'})
    assert fini.wait(5) and not any(recu)
    with pytest.raises(vsphere.VsphereError, match='aucune empreinte'):
        vsphere.https_epingle('https://vc.example.test/sdk', '', 'POST')
