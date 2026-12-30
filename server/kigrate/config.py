"""Chemins et réglages de l'appliance (surchargeables par variables d'environnement pour les tests)."""
import os

VAR = os.environ.get('KIGRATE_DONNEES', '/var/lib/kigrate/data')
ETC = os.environ.get('KIGRATE_ETC', os.path.join(VAR, 'prive'))          # clé maîtresse, clé SSH de l'agent de nœud
DB = os.environ.get('KIGRATE_DB', os.path.join(VAR, 'kigrate.sqlite'))
SECRET_KEY = os.environ.get('KIGRATE_SECRET_KEY', os.path.join(ETC, 'secret.key'))
TLS_CERT = os.environ.get('KIGRATE_TLS_CERT', os.path.join(ETC, 'tls.crt'))
TLS_KEY = os.environ.get('KIGRATE_TLS_KEY', os.path.join(ETC, 'tls.key'))
SSH_DIR = os.environ.get('KIGRATE_SSH_DIR', os.path.join(ETC, 'ssh'))
# Pilotes et outils invités de la cible (virtio-win-guest-tools.exe), déposés par l'administrateur ou téléchargés
OUTILS = os.environ.get('KIGRATE_OUTILS', os.path.join(VAR, 'outils'))
SIMULATION = os.environ.get('KIGRATE_SIMULATION') == '1'      # tests unitaires : aucune commande système réelle
# Image Docker (KIGRATE_CONTENEUR=1, posé par le Dockerfile) : un seul compte (celui du service), pas de systemd,
# pas de hot-add ; console = docker compose exec kigrate kigrate-ctl …
CONTENEUR = os.environ.get('KIGRATE_CONTENEUR') == '1'


def appliance() -> bool:
    """Appliance immuable : variable posée par l'unité du service."""
    return os.environ.get('KIGRATE_APPLIANCE') == '1'
