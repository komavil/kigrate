"""kigrate : migration de machines virtuelles entre hyperviseurs (VMware vSphere → Proxmox VE ; entre vCenter)."""
import os

_v = os.path.join(os.path.dirname(__file__), 'VERSION')
__version__ = open(_v).read().strip() if os.path.exists(_v) else '0.0.1-alpha'

_VENDOR = os.path.join(os.path.dirname(os.path.abspath(__file__)), '_vendor')
if _VENDOR not in __import__('sys').path:
    __import__('sys').path.insert(0, _VENDOR)   # ksocle figé (bibliothèque commune, _vendor/KSOCLE) : prioritaire
PROFIL_KSOCLE = 'local'                         # administration commune (ksocle.admin), réglée au plus léger : administration.py
