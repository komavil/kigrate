"""Flux réseau de kigrate : source unique de la page Ports (interface, docs/ports*.md, docs/ports.html, schémas).

Relevé dans le code (2026-12-26) :
  - écoute : service HTTPS 8443/TCP (main.py), redirigé depuis 443 ; pare-feu livré appliance/nftables.conf : 443/TCP,
    réponse DHCP (67 → 68/UDP), ping ; pas de serveur SSH dans l'appliance (appliance/configurer-systeme.sh) ;
  - vCenter et ESXi : vsphere.py (API 443/TCP, transferts des opérations invitées vers les hôtes ESXi) ;
  - Proxmox VE : proxmox.py (API https://<nœud>:8006), sshnode.py (SSH 22/TCP : flux de blocs, agent de nœud) ;
  - contrôles après bascule et retour : checks.py (ping, RDP 3389, SSH 22, HTTPS 443 par défaut, ports TCP du
    plan) ; en test, les mêmes contrôles partent du nœud Proxmox (espace de noms isolé, relais par SSH) ;
  - vMotion entre vCenter : vsphere.py (ServiceLocator https://<vCenter de destination>:443) ; 8000 et 902/TCP
    entre hôtes ESXi = exigences VMware (article Broadcom 344959).
  - sauvegarde de l'application (0.3.0) : appbackup.py, destinations SMB (smbclient, 445/TCP), NFS v3 (libnfs :
    portmapper 111/TCP, mountd au port annoncé par le serveur, NFS 2049/TCP) et SFTP (22/TCP) ;
  - système immuable (0.5.0) : mise à jour par image et attestation (socle.py, systemd-sysupdate : release GitHub
    ou miroir HTTPS, 443/TCP ; rien quand les fichiers sont envoyés depuis le poste), syslog distant facultatif
    (propriété kigrate.syslog, rsyslog, 514/UDP par défaut).
Hyper-V n'est pas pris en charge en 0.5 : aucun flux Hyper-V.
"""

APPLIANCE = {'fr': 'Appliance kigrate', 'en': 'kigrate appliance'}
POSTE = {'fr': "Poste d'administration", 'en': 'Administrator workstation'}
VC_SRC = {'fr': 'vCenter source', 'en': 'Source vCenter'}
VC_DST = {'fr': 'vCenter de destination', 'en': 'Target vCenter'}
ESX_SRC = {'fr': 'Hôtes ESXi source', 'en': 'Source ESXi hosts'}
ESX_DST = {'fr': 'Hôtes ESXi de destination', 'en': 'Target ESXi hosts'}
PVE = {'fr': 'Nœud Proxmox VE', 'en': 'Proxmox VE node'}
VMS = {'fr': 'VM migrées', 'en': 'Migrated VMs'}
NAS = {'fr': 'Destination des sauvegardes', 'en': 'Backup destination'}
MAJ = {'fr': 'Source des mises à jour (release GitHub, miroir HTTPS)', 'en': 'Update source (GitHub release, HTTPS mirror)'}
CVE = {'fr': 'Bases de failles (Debian, OSV)', 'en': 'Vulnerability databases (Debian, OSV)'}
SMTP = {'fr': 'Serveur d\'e-mail', 'en': 'E-mail server'}
M365 = {'fr': 'Connexion Microsoft 365', 'en': 'Microsoft 365 sign-in'}
SYSLOG = {'fr': 'Serveur syslog', 'en': 'Syslog server'}

DONNEES = {
    'id': 'kigrate',
    'name': 'kigrate',
    'intro': {
        'fr': "L'appliance n'écoute que sur 443/TCP, plus 22/TCP le temps d'un accès système. Tous les autres flux partent d'elle, sauf ceux du vMotion entre "
              "vCenter. Ni VDDK, ni NFC, ni NBD : les disques sont lus par rattachement à chaud.",
        'en': 'The appliance listens on 443/TCP only, and on 22/TCP during a system access. Every other flow is opened by the appliance, except the cross '
              'vCenter vMotion flows. No VDDK, NFC or NBD: disks are read through hot-add.',
    },
    # logo de kigrate (direction A, docs/logo/) au trait 24×24 : le disque coupé en deux, une moitié glissée le
    # long de la coupe (tracés du signe de 96 u à l'échelle 1/4, moitiés écartées de part et d'autre de la coupe)
    'icon_app': 'M14.72 5.49A8.5 8.5 0 0 0 6.22 20.21z '
                'M17.78 3.79A8.5 8.5 0 0 1 9.28 18.51z',
    'flows': [
        {'id': 'ui', 'src': POSTE, 'dst': APPLIANCE, 'port': '443', 'proto': 'TCP', 'required': True,
         'note': {'fr': 'interface web et API', 'en': 'web interface and API'}},
        {'id': 'acces-ssh', 'src': POSTE, 'dst': APPLIANCE, 'port': '22', 'proto': 'TCP', 'required': False,
         'note': {'fr': "accès système, fermé d'usine, ouvert pour une durée",
                  'en': 'system access, closed by default, opened for a set time'}},
        {'id': 'dhcp', 'src': APPLIANCE, 'dst': {'fr': 'Serveur DHCP', 'en': 'DHCP server'}, 'port': '67',
         'proto': 'UDP', 'required': False,
         'note': {'fr': 'réponse vers 68/UDP ; appliance en DHCP', 'en': 'reply to 68/UDP; appliance on DHCP'}},
        {'id': 'dns', 'src': APPLIANCE, 'dst': {'fr': 'Serveur DNS', 'en': 'DNS server'}, 'port': '53',
         'proto': 'TCP+UDP', 'required': False,
         'note': {'fr': 'plateformes déclarées par leur nom', 'en': 'platforms registered by name'}},
        {'id': 'ntp', 'src': APPLIANCE, 'dst': {'fr': 'Serveur NTP', 'en': 'NTP server'}, 'port': '123',
         'proto': 'UDP', 'required': True,
         'note': {'fr': 'serveur reçu par DHCP, sinon pool Debian', 'en': 'server from DHCP, else Debian pool'}},
        {'id': 'vc', 'src': APPLIANCE, 'dst': VC_SRC, 'port': '443', 'proto': 'TCP', 'required': True,
         'note': {'fr': 'API vSphere', 'en': 'vSphere API'}},
        {'id': 'esx', 'src': APPLIANCE, 'dst': ESX_SRC, 'port': '443', 'proto': 'TCP', 'required': True,
         'note': {'fr': 'opérations invitées (scripts de préparation)', 'en': 'guest operations (preparation scripts)'}},
        {'id': 'pve-api', 'src': APPLIANCE, 'dst': PVE, 'port': '8006', 'proto': 'TCP', 'required': True,
         'note': {'fr': 'API Proxmox VE', 'en': 'Proxmox VE API'}},
        {'id': 'pve-ssh', 'src': APPLIANCE, 'dst': PVE, 'port': '22', 'proto': 'TCP', 'required': True,
         'note': {'fr': 'réplication, retour, agent de nœud', 'en': 'replication, rollback, node agent'}},
        {'id': 'ping', 'src': APPLIANCE, 'dst': VMS, 'port': '—', 'proto': 'ICMP', 'required': True,
         'note': {'fr': 'ping après bascule et retour', 'en': 'ping after cutover and rollback'}},
        {'id': 'rdp', 'src': APPLIANCE, 'dst': VMS, 'port': '3389', 'proto': 'TCP', 'required': False,
         'note': {'fr': 'contrôle RDP', 'en': 'RDP check'}},
        {'id': 'ssh', 'src': APPLIANCE, 'dst': VMS, 'port': '22', 'proto': 'TCP', 'required': False,
         'note': {'fr': 'contrôle SSH', 'en': 'SSH check'}},
        {'id': 'https', 'src': APPLIANCE, 'dst': VMS, 'port': '443', 'proto': 'TCP', 'required': False,
         'note': {'fr': 'contrôle HTTPS (port réglable dans le plan)', 'en': 'HTTPS check (port set in the plan)'}},
        {'id': 'tcp', 'src': APPLIANCE, 'dst': VMS, 'port': '1-65535', 'proto': 'TCP', 'required': False,
         'hors_schema': True,
         'note': {'fr': 'ports TCP choisis dans le plan', 'en': 'TCP ports chosen in the plan'}},
        {'id': 'nfs', 'src': PVE, 'dst': {'fr': 'Serveur NFS', 'en': 'NFS server'}, 'port': '2049', 'proto': 'TCP',
         'required': False,
         'note': {'fr': 'stockage NFS créé sur la destination', 'en': 'NFS storage created on the target'}},
        {'id': 'repo-80', 'src': {'fr': 'VM source Linux', 'en': 'Linux source VM'},
         'dst': {'fr': 'Dépôts de paquets', 'en': 'Package repositories'}, 'port': '80', 'proto': 'TCP',
         'required': False,
         'note': {'fr': "qemu-guest-agent s'il manque", 'en': 'qemu-guest-agent when missing'}},
        {'id': 'repo-443', 'src': {'fr': 'VM source Linux', 'en': 'Linux source VM'},
         'dst': {'fr': 'Dépôts de paquets', 'en': 'Package repositories'}, 'port': '443', 'proto': 'TCP',
         'required': False,
         'note': {'fr': "qemu-guest-agent s'il manque", 'en': 'qemu-guest-agent when missing'}},
        {'id': 'vm-vc', 'src': APPLIANCE, 'dst': VC_DST, 'port': '443', 'proto': 'TCP', 'required': True,
         'note': {'fr': 'vMotion entre vCenter : API', 'en': 'cross vCenter vMotion: API'}},
        {'id': 'vm-vcvc', 'src': VC_SRC, 'dst': VC_DST, 'port': '443', 'proto': 'TCP', 'required': True,
         'note': {'fr': 'vMotion entre vCenter', 'en': 'cross vCenter vMotion'}},
        {'id': 'vm-8000', 'src': ESX_SRC, 'dst': ESX_DST, 'port': '8000', 'proto': 'TCP', 'required': True,
         'note': {'fr': 'vMotion (mémoire de la VM)', 'en': 'vMotion (VM memory)'}},
        {'id': 'vm-902', 'src': ESX_SRC, 'dst': ESX_DST, 'port': '902', 'proto': 'TCP', 'required': True,
         'note': {'fr': 'NFC (copie des disques)', 'en': 'NFC (disk copy)'}},
        {'id': 'bk-smb', 'src': APPLIANCE, 'dst': NAS, 'port': '445', 'proto': 'TCP', 'required': False,
         'note': {'fr': "sauvegarde de l'application, SMB 2/3", 'en': 'application backup, SMB 2/3'}},
        {'id': 'bk-rpc', 'src': APPLIANCE, 'dst': NAS, 'port': '111', 'proto': 'TCP', 'required': False,
         'note': {'fr': "sauvegarde de l'application, NFS v3 : portmapper", 'en': 'application backup, NFS v3: portmapper'}},
        {'id': 'bk-mountd', 'src': APPLIANCE, 'dst': NAS, 'port': '20048', 'proto': 'TCP', 'required': False,
         'note': {'fr': 'NFS v3 : mountd (port fixé sur le serveur, 20048 courant)',
                  'en': 'NFS v3: mountd (port set on the server, 20048 usual)'}},
        {'id': 'bk-nfs', 'src': APPLIANCE, 'dst': NAS, 'port': '2049', 'proto': 'TCP', 'required': False,
         'note': {'fr': "sauvegarde de l'application, NFS v3", 'en': 'application backup, NFS v3'}},
        {'id': 'bk-sftp', 'src': APPLIANCE, 'dst': NAS, 'port': '22', 'proto': 'TCP', 'required': False,
         'note': {'fr': "sauvegarde de l'application, SFTP", 'en': 'application backup, SFTP'}},
        {'id': 'maj', 'src': APPLIANCE, 'dst': MAJ, 'port': '443', 'proto': 'TCP', 'required': False,
         'note': {'fr': 'images socle et kigrate, paires signées, attestation ; rien si envoi depuis le poste',
                  'en': 'base and kigrate images, signed pairs, attestation; none if uploaded from workstation'}},
        {'id': 'cve', 'src': APPLIANCE, 'dst': CVE, 'port': '443', 'proto': 'TCP', 'required': False,
         'note': {'fr': 'security-tracker.debian.org, api.osv.dev ; après accord, rien si import par fichier',
                  'en': 'security-tracker.debian.org, api.osv.dev; once allowed, none with file import'}},
        {'id': 'syslog', 'src': APPLIANCE, 'dst': SYSLOG, 'port': '514', 'proto': 'UDP', 'required': False,
         'note': {'fr': 'journaux du système et de la maintenance (kigrate.syslog), nouvelles failles graves',
                  'en': 'system and maintenance logs (kigrate.syslog), new serious vulnerabilities'}},
        {'id': 'smtp', 'src': APPLIANCE, 'dst': SMTP, 'port': '587', 'proto': 'TCP', 'required': False,
         'note': {'fr': 'alertes ; port réglable (25, 465 ou 587)', 'en': 'alerts; adjustable port (25, 465 or 587)'}},
        {'id': 'm365', 'src': APPLIANCE, 'dst': M365, 'port': '443', 'proto': 'TCP', 'required': False,
         'note': {'fr': 'login.microsoftonline.com, seulement pour des alertes par un compte Microsoft',
                  'en': 'login.microsoftonline.com, only for alerts through a Microsoft account'}},
    ],
    'notes': [
        {'fr': "En test, les contrôles partent du nœud Proxmox (réseau isolé, sans carte physique) : aucun flux de plus "
               "à ouvrir.",
         'en': 'In test mode, checks run from the Proxmox node (isolated network, no physical port): no extra flow '
               'to open.'},
        {'fr': 'Hyper-V n\'est pas encore pris en charge : aucun flux Hyper-V.',
         'en': 'Hyper-V is not supported yet: no Hyper-V flow.'},
        {'fr': "Sauvegarde de l'application : un seul type de destination à la fois (SMB, NFS v3 ou SFTP).",
         'en': 'Application backup: one destination type at a time (SMB, NFS v3 or SFTP).'},
        {'fr': "Appliance : le service écoute sur 8443, joignable seulement au travers de la redirection du pare-feu ; aucun port 80, "
               "SSH fermé d'usine (accès système).",
         'en': 'Appliance: the service listens on 8443, reachable only through the firewall redirection; no port 80, SSH closed by '
               'default (system access).'},
    ],
    'deployments': [
        {'id': 'vmware-proxmox', 'title': {'fr': 'VMware → Proxmox VE', 'en': 'VMware → Proxmox VE'},
         'nodes': [
             {'id': 'poste', 'col': 0, 'row': 0, 'rows': 2, 'icon': 'navigateur',
              'label': {'fr': 'Poste admin', 'en': 'Admin workstation'}, 'sub': [{'fr': 'navigateur', 'en': 'browser'}]},
             {'id': 'svc', 'col': 0, 'row': 3, 'rows': 3, 'icon': 'dns',
              'label': {'fr': 'Services réseau', 'en': 'Network services'}, 'sub': ['DHCP, DNS, NTP']},
             {'id': 'app', 'col': 1, 'row': 0, 'rows': 9, 'icon': 'self', 'label': APPLIANCE,
              'sub': [{'fr': 'appliance OVA', 'en': 'OVA appliance'}, {'fr': 'écoute 443/TCP', 'en': 'listens on 443/TCP'}]},
             {'id': 'vc', 'col': 2, 'row': 0, 'rows': 2, 'icon': 'vmware', 'label': 'vCenter', 'sub': [{'fr': 'source', 'en': 'source'}]},
             {'id': 'esx', 'col': 2, 'row': 2, 'rows': 2, 'icon': 'vmware',
              'label': {'fr': 'Hôtes ESXi', 'en': 'ESXi hosts'}, 'sub': [{'fr': 'source', 'en': 'source'}]},
             {'id': 'pve', 'col': 2, 'row': 4, 'rows': 2, 'icon': 'proxmox', 'label': PVE},
             {'id': 'vms', 'col': 2, 'row': 6, 'rows': 3, 'icon': 'vm', 'label': VMS,
              'sub': [{'fr': 'contrôles après bascule', 'en': 'checks after cutover'}]},
         ],
         'links': [
             {'from': 'poste', 'to': 'app', 'port': '443', 'proto': 'tcp', 'flow': 'ui'},
             {'from': 'poste', 'to': 'app', 'port': '22', 'proto': 'tcp', 'flow': 'acces-ssh'},
             {'from': 'app', 'to': 'svc', 'port': '67', 'proto': 'udp', 'flow': 'dhcp'},
             {'from': 'app', 'to': 'svc', 'port': '53', 'proto': 'tcp+udp', 'flow': 'dns'},
             {'from': 'app', 'to': 'svc', 'port': '123', 'proto': 'udp', 'flow': 'ntp'},
             {'from': 'app', 'to': 'vc', 'port': '443', 'proto': 'tcp', 'flow': 'vc'},
             {'from': 'app', 'to': 'esx', 'port': '443', 'proto': 'tcp', 'flow': 'esx'},
             {'from': 'app', 'to': 'pve', 'port': '8006', 'proto': 'tcp', 'flow': 'pve-api'},
             {'from': 'app', 'to': 'pve', 'port': '22', 'proto': 'tcp', 'flow': 'pve-ssh'},
             {'from': 'app', 'to': 'vms', 'proto': 'autre', 'autre': 'ICMP', 'flow': 'ping'},
             {'from': 'app', 'to': 'vms', 'port': '3389', 'proto': 'tcp', 'flow': 'rdp'},
             {'from': 'app', 'to': 'vms', 'port': '22', 'proto': 'tcp', 'flow': 'ssh'},
             {'from': 'app', 'to': 'vms', 'port': '443', 'proto': 'tcp', 'flow': 'https'},
         ]},
        {'id': 'vmotion', 'title': {'fr': 'vCenter → vCenter (vMotion)', 'en': 'vCenter → vCenter (vMotion)'},
         'nodes': [
             {'id': 'app', 'col': 0, 'row': 0, 'rows': 6, 'icon': 'self', 'label': APPLIANCE,
              'sub': [{'fr': 'écoute 443/TCP', 'en': 'listens on 443/TCP'}]},
             {'id': 'vc', 'col': 1, 'row': 0, 'rows': 2, 'icon': 'vmware', 'label': 'vCenter', 'sub': [{'fr': 'source', 'en': 'source'}]},
             {'id': 'esx', 'col': 1, 'row': 4, 'rows': 3, 'icon': 'vmware',
              'label': {'fr': 'Hôtes ESXi', 'en': 'ESXi hosts'}, 'sub': [{'fr': 'source', 'en': 'source'}]},
             {'id': 'vcd', 'col': 2, 'row': 1, 'rows': 3, 'icon': 'vmware', 'label': 'vCenter', 'sub': [{'fr': 'destination', 'en': 'target'}]},
             {'id': 'esxd', 'col': 2, 'row': 5, 'rows': 3, 'icon': 'vmware',
              'label': {'fr': 'Hôtes ESXi', 'en': 'ESXi hosts'}, 'sub': [{'fr': 'destination', 'en': 'target'}]},
         ],
         'links': [
             {'from': 'app', 'to': 'vc', 'port': '443', 'proto': 'tcp', 'flow': 'vc'},
             {'from': 'app', 'to': 'vcd', 'port': '443', 'proto': 'tcp', 'flow': 'vm-vc'},
             {'from': 'vc', 'to': 'vcd', 'port': '443', 'proto': 'tcp', 'flow': 'vm-vcvc'},
             {'from': 'esx', 'to': 'esxd', 'port': '8000', 'proto': 'tcp', 'flow': 'vm-8000'},
             {'from': 'esx', 'to': 'esxd', 'port': '902', 'proto': 'tcp', 'flow': 'vm-902'},
         ]},
        {'id': 'annexes', 'title': {'fr': 'Préparation et stockage', 'en': 'Preparation and storage'},
         'desc': {'fr': 'Flux optionnels, hors appliance.', 'en': 'Optional flows, not from the appliance.'},
         'nodes': [
             {'id': 'vmsrc', 'col': 0, 'row': 0, 'rows': 2, 'icon': 'linux',
              'label': {'fr': 'VM source Linux', 'en': 'Linux source VM'},
              'sub': [{'fr': 'sur les hôtes ESXi source', 'en': 'on the source ESXi hosts'}]},
             {'id': 'repo', 'col': 1, 'row': 0, 'rows': 2, 'icon': 'internet',
              'label': {'fr': 'Dépôts de paquets', 'en': 'Package repositories'},
              'sub': ['qemu-guest-agent']},
             {'id': 'pve', 'col': 0, 'row': 2, 'rows': 2, 'icon': 'proxmox', 'label': PVE},
             {'id': 'nfs', 'col': 1, 'row': 2, 'rows': 2, 'icon': 'stockage',
              'label': {'fr': 'Serveur NFS', 'en': 'NFS server'}},
         ],
         'links': [
             {'from': 'vmsrc', 'to': 'repo', 'port': '80', 'proto': 'tcp', 'flow': 'repo-80'},
             {'from': 'vmsrc', 'to': 'repo', 'port': '443', 'proto': 'tcp', 'flow': 'repo-443'},
             {'from': 'pve', 'to': 'nfs', 'port': '2049', 'proto': 'tcp', 'flow': 'nfs'},
         ]},
        {'id': 'sauvegarde', 'title': {'fr': "Sauvegarde de l'application", 'en': 'Application backup'},
         'desc': {'fr': 'Fichier .kbak planifié vers un partage SMB, NFS v3 ou SFTP.',
                  'en': 'Scheduled .kbak file to an SMB, NFS v3 or SFTP share.'},
         'nodes': [
             {'id': 'app', 'col': 0, 'row': 0, 'rows': 5, 'icon': 'self', 'label': APPLIANCE,
              'sub': [{'fr': 'sauvegarde planifiée', 'en': 'scheduled backup'}]},
             {'id': 'nas', 'col': 1, 'row': 0, 'rows': 5, 'icon': 'stockage', 'label': NAS,
              'sub': [{'fr': 'NAS, serveur', 'en': 'NAS, server'}]},
         ],
         'links': [
             {'from': 'app', 'to': 'nas', 'port': '445', 'proto': 'tcp', 'flow': 'bk-smb'},
             {'from': 'app', 'to': 'nas', 'port': '111', 'proto': 'tcp', 'flow': 'bk-rpc'},
             {'from': 'app', 'to': 'nas', 'port': '20048', 'proto': 'tcp', 'flow': 'bk-mountd'},
             {'from': 'app', 'to': 'nas', 'port': '2049', 'proto': 'tcp', 'flow': 'bk-nfs'},
             {'from': 'app', 'to': 'nas', 'port': '22', 'proto': 'tcp', 'flow': 'bk-sftp'},
         ]},
        {'id': 'systeme', 'title': {'fr': 'Système immuable', 'en': 'Immutable system'},
         'desc': {'fr': 'Mise à jour par image, journaux du système et alertes par e-mail, facultatifs.',
                  'en': 'Image update, system logs and e-mail alerts, optional.'},
         'nodes': [
             {'id': 'app', 'col': 0, 'row': 0, 'rows': 10, 'icon': 'self', 'label': APPLIANCE,
              'sub': [{'fr': 'images vérifiées, A/B', 'en': 'verified images, A/B'}]},
             {'id': 'maj', 'col': 1, 'row': 0, 'rows': 2, 'icon': 'github',
              'label': {'fr': 'Mises à jour', 'en': 'Updates'},
              'sub': [{'fr': 'socle et kigrate', 'en': 'base and kigrate'},
                      {'fr': 'GitHub, miroir HTTPS', 'en': 'GitHub, HTTPS mirror'}]},
             {'id': 'cve', 'col': 1, 'row': 2, 'rows': 2, 'icon': 'internet',
              'label': {'fr': 'Bases de failles', 'en': 'Vulnerability data'},
              'sub': [{'fr': 'Debian, OSV, facultatif', 'en': 'Debian, OSV, optional'}]},
             {'id': 'syslog', 'col': 1, 'row': 4, 'rows': 2, 'icon': 'dns', 'label': SYSLOG,
              'sub': [{'fr': 'facultatif', 'en': 'optional'}]},
             {'id': 'smtp', 'col': 1, 'row': 6, 'rows': 2, 'icon': 'dns', 'label': SMTP,
              'sub': [{'fr': 'alertes, facultatif', 'en': 'alerts, optional'}]},
             {'id': 'm365', 'col': 1, 'row': 8, 'rows': 2, 'icon': 'internet', 'label': M365,
              'sub': [{'fr': 'alertes par un compte Microsoft', 'en': 'alerts through a Microsoft account'}]},
         ],
         'links': [
             {'from': 'app', 'to': 'maj', 'port': '443', 'proto': 'tcp', 'flow': 'maj'},
             {'from': 'app', 'to': 'cve', 'port': '443', 'proto': 'tcp', 'flow': 'cve'},
             {'from': 'app', 'to': 'syslog', 'port': '514', 'proto': 'udp', 'flow': 'syslog'},
             {'from': 'app', 'to': 'smtp', 'port': '587', 'proto': 'tcp', 'flow': 'smtp'},
             {'from': 'app', 'to': 'm365', 'port': '443', 'proto': 'tcp', 'flow': 'm365'},
         ]},
    ],
}
