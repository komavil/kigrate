# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appliance kigrate, partie propre (appliance/kigrate_socle/__init__.py) : migrations jamais coupées, disques de VM sources
rattachés, service root enfermé, second contrôleur SCSI. Le moteur commun est essayé par appliance/tests/commun.

Lancer : python3 -m pytest appliance/tests -q (depuis la racine du dépôt)."""
from __future__ import annotations

import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / 'commun'))
from test_appliance import APPLIANCE, D, app_conf, env  # noqa: E402,F401  (fixture env)

sys.path.insert(0, str(APPLIANCE.parent / 'server'))
import kigrate_socle as ks  # noqa: E402


def test_declaration():
    assert (D.nom, D.uid, D.paquet, D.var_donnees, app_conf()['SOCLE_LABEL']) == ('kigrate', 0, 'kigrate', 'KIGRATE_DONNEES', 'KIGRATE')


def test_cle_de_publication_figee(tmp_path):
    r = subprocess.run(['gpg', '--homedir', str(tmp_path), '--batch', '--show-keys', '--with-colons',
                        str(APPLIANCE / 'socle/kigrate-publication.gpg')], capture_output=True, text=True)
    asc = subprocess.run(['gpg', '--homedir', str(tmp_path), '--batch', '--show-keys', '--with-colons',
                          str(APPLIANCE / 'socle/kigrate-publication.asc')], capture_output=True, text=True)
    fpr = [x for x in r.stdout.splitlines() if x.startswith('fpr')]
    assert fpr and fpr == [x for x in asc.stdout.splitlines() if x.startswith('fpr')]


def test_port_443_seul():
    assert D.redirections == {('tcp', 443): 8443}
    t = (APPLIANCE / 'nftables.conf').read_text()
    assert 'udp dport' not in t.replace('udp sport 67 udp dport 68', '')
    assert 'ct status dnat tcp dport 8443 accept' in t


def test_une_operation_du_moteur_a_son_travail():
    """Chaque sorte d'opération de la file annonce un travail déclaré : aucune ne serait coupée sans qu'on le sache."""
    from kigrate import jobs
    assert set(jobs.TRAVAUX.values()) <= {*ks.MIGRATION, 'sauvegarde'}
    assert D.travaux['bascule'].duree is None and D.travaux['retour'].duree is None
    assert D.intouchables == ('bascule', 'retour', 'restauration')


def test_bascule_intouchable_plus_longtemps_que_ses_etapes_muettes():
    from ksocle.appliance import voie
    assert voie.INTOUCHABLE_MAX >= ks.SANS_AVANCE


@pytest.mark.parametrize('vus, disques, complet, attendu', [
    ([], [], True, []),
    (['bascule d\'une VM en cours'], ['sdc'], True, [('bascule d\'une VM en cours', 'cutover of a VM in progress')]),
    (['bascule d\'une VM en cours'], [], False, [('bascule d\'une VM en cours', 'cutover of a VM in progress')]),
    (['sauvegarde de l\'application en cours'], [], True, []),
    ([], ['sdc'], True, [ks.DISQUES]),
    ([], ['sdc'], False, [])])
def test_occupe(monkeypatch, vus, disques, complet, attendu):
    from ksocle.appliance import voie
    monkeypatch.setattr(voie, 'travaux', lambda: (vus, []))
    monkeypatch.setattr(ks, 'disques_rattaches', lambda: disques)
    assert ks.occupe(complet) == (attendu, [])


@pytest.mark.parametrize('liste, attendu', [
    ([('sda', 'disk', 'sas'), ('sdb', 'disk', 'sas'), ('sr0', 'rom', 'sata')], []),
    ([('sda', 'disk', 'sas'), ('sdb', 'disk', 'sas'), ('sdc', 'disk', 'sas'), ('sdd', 'disk', 'usb'), ('zram0', 'disk', None)], ['sdc'])])
def test_disques_rattaches(monkeypatch, liste, attendu):
    from ksocle.appliance import moteur as m

    def run(cmd, *a, **k):
        sortie = {'findmnt': '/dev/sdb1\n'}.get(cmd[0]) or ('sdb\n' if 'PKNAME' in cmd else json.dumps(
            {'blockdevices': [{'name': n, 'type': t, 'tran': r} for n, t, r in liste]}))
        return subprocess.CompletedProcess(cmd, 0, sortie, '')
    monkeypatch.setattr(m, '_run', run)
    monkeypatch.setattr(m, 'socle', lambda: types.SimpleNamespace(DONNEES='/data', etat_initramfs=lambda: {'disque': 'sda'}))
    assert ks.disques_rattaches() == attendu
    monkeypatch.setattr(m, 'socle', lambda: types.SimpleNamespace(DONNEES='/data', etat_initramfs=lambda: {}))
    assert ks.disques_rattaches() == []


def test_ovf_second_controleur():
    t = (APPLIANCE / 'ovf.py').read_text()
    assert t.count('<rasd:ResourceSubType>VirtualSCSI</rasd:ResourceSubType>') == 2 and 'disk.EnableUUID' in t
    assert 'vmw_pvscsi' in (APPLIANCE / 'configurer-systeme.sh').read_text()


def test_pvscsi_exige_en_amd64_seulement():
    b, c = ((APPLIANCE / f).read_text().splitlines() for f in ('build-appli.sh', 'configurer-systeme.sh'))
    assert [l for l in b if 'modinfo' in l and 'vmw_pvscsi' in l][0].startswith('[ "$ARCH" != amd64 ] || ')
    assert [l for l in c if "'vmw_pvscsi" in l][0].startswith('[ "$(dpkg --print-architecture)" != amd64 ] || ')


def test_image():
    b = (APPLIANCE / 'build-appli.sh').read_text()
    assert 'python3-pyvmomi' in b and 'openssh-client' in b and 'KIGRATE_DONNEES=$d' in b and '/usr/lib/kigrate/askpass' in b
    assert 'kigrate-ops' not in b and '/opt/kigrate' not in b
