"""Image Docker (KIGRATE_CONTENEUR=1) : pas de hot-add (l'UUID lu serait celui de l'hôte Docker), console sans root
(docker compose exec), redémarrage après restauration par la sortie du processus (Docker le relance), Dockerfile et
docker-compose livrés cohérents (non root, HEALTHCHECK, labels OCI, ksocle-maj désactivé par défaut)."""
import os
import re
import threading

import pytest

from kigrate import cli, config, hotadd, sauvegarde
from outils_admin import vider

RACINE = os.path.join(os.path.dirname(__file__), '..', '..')


@pytest.fixture
def conteneur(monkeypatch):
    monkeypatch.setattr(config, 'CONTENEUR', True)
    monkeypatch.setattr(config, 'SIMULATION', False)
    monkeypatch.delenv('KIGRATE_SELF_UUID', raising=False)


def test_hotadd_refuse_en_conteneur(conteneur):
    with pytest.raises(hotadd.HotAddError, match='Docker'):
        hotadd._dmi_uuids()


def test_enroll_code_sans_root_en_conteneur(conteneur, monkeypatch, capsys):
    monkeypatch.setattr(os, 'geteuid', lambda: 1000)
    vider()
    assert cli.main(['enroll-code']) in (None, 0)
    assert re.search(r'[0-9A-F]{4}(-[0-9A-F]{4}){3}', capsys.readouterr().out.strip())


def test_redemarrage_par_sortie(conteneur, monkeypatch):
    vus = []

    class Minuterie:
        def __init__(self, delai, f, args):
            vus.append((delai, f, args))

        def start(self):
            vus.append('lance')
    monkeypatch.setattr(threading, 'Timer', Minuterie)
    sauvegarde.apres_restauration()
    assert vus == [(3, os._exit, (75,)), 'lance']


def _lire(*p):
    with open(os.path.join(RACINE, *p), encoding='utf-8') as f:
        return f.read()


def test_dockerfile():
    d = _lire('Dockerfile')
    assert re.search(r'^USER 1000:1000$', d, re.M) and 'HEALTHCHECK' in d and 'KIGRATE_CONTENEUR=1' in d
    for lab in ('title', 'version', 'licenses', 'source', 'description'):
        assert f'org.opencontainers.image.{lab}' in d, lab


def test_compose():
    yaml = pytest.importorskip('yaml')
    c = yaml.safe_load(_lire('deploiement', 'docker-compose.yml'))
    s = c['services']
    assert 'profiles' not in s['kigrate'] and s['kigrate']['read_only'] is True
    assert s['kigrate']['cap_drop'] == ['ALL'] and 'no-new-privileges:true' in s['kigrate']['security_opt']
    for n in ('ksocle-maj', 'ksocle-maj-proxy', 'ksocle-maj-init'):
        assert s[n]['profiles'] == ['maj'], n
    assert not any('docker.sock' in v for v in s['kigrate'].get('volumes', []))
    assert s['ksocle-maj']['environment']['KSOCLE_MAJ_SERVICES'] == 'kigrate'
    assert c['networks']['maj']['internal'] is True


def test_jamais_appliance_en_conteneur():
    """L'appliance se reconnaît à la variable posée par son unité : jamais dans l'image Docker."""
    assert not config.appliance() and 'KIGRATE_APPLIANCE' not in _lire('Dockerfile') + _lire('deploiement', 'docker-compose.yml')
