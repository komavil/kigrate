# kigrate — Ports et flux réseau

L'appliance n'écoute que sur 443/TCP, plus 22/TCP le temps d'un accès système. Tous les autres flux partent d'elle, sauf ceux du vMotion entre vCenter. Ni VDDK, ni NFC, ni NBD : les disques sont lus par rattachement à chaud.

### VMware → Proxmox VE

![VMware → Proxmox VE](images/ports-vmware-proxmox-fr.svg)

### vCenter → vCenter (vMotion)

![vCenter → vCenter (vMotion)](images/ports-vmotion-fr.svg)

### Préparation et stockage

Flux optionnels, hors appliance.

![Préparation et stockage](images/ports-annexes-fr.svg)

### Sauvegarde de l'application

Fichier .kbak planifié vers un partage SMB, NFS v3 ou SFTP.

![Sauvegarde de l'application](images/ports-sauvegarde-fr.svg)

### Système immuable

Mise à jour par image, journaux du système et alertes par e-mail, facultatifs.

![Système immuable](images/ports-systeme-fr.svg)

_TCP ━━ · UDP ╍╍ · Autre (série, Bluetooth, local…) ┈┈ — la flèche part de qui ouvre la connexion ; pastille en tirets : optionnel._

## Flux

| Source → Destination | Port | Protocole |
|---|---|---|
| Poste d'administration → Appliance kigrate — interface web et API | 443 | TCP |
| Poste d'administration → Appliance kigrate _(optionnel)_ — accès système, fermé d'usine, ouvert pour une durée | 22 | TCP |
| Appliance kigrate → Serveur DHCP _(optionnel)_ — réponse vers 68/UDP ; appliance en DHCP | 67 | UDP |
| Appliance kigrate → Serveur DNS _(optionnel)_ — plateformes déclarées par leur nom | 53 | TCP+UDP |
| Appliance kigrate → Serveur NTP — serveur reçu par DHCP, sinon pool Debian | 123 | UDP |
| Appliance kigrate → vCenter source — API vSphere | 443 | TCP |
| Appliance kigrate → Hôtes ESXi source — opérations invitées (scripts de préparation) | 443 | TCP |
| Appliance kigrate → Nœud Proxmox VE — API Proxmox VE | 8006 | TCP |
| Appliance kigrate → Nœud Proxmox VE — réplication, retour, agent de nœud | 22 | TCP |
| Appliance kigrate → VM migrées — ping après bascule et retour | — | ICMP |
| Appliance kigrate → VM migrées _(optionnel)_ — contrôle RDP | 3389 | TCP |
| Appliance kigrate → VM migrées _(optionnel)_ — contrôle SSH | 22 | TCP |
| Appliance kigrate → VM migrées _(optionnel)_ — contrôle HTTPS (port réglable dans le plan) | 443 | TCP |
| Appliance kigrate → VM migrées _(optionnel)_ — ports TCP choisis dans le plan | 1-65535 | TCP |
| Nœud Proxmox VE → Serveur NFS _(optionnel)_ — stockage NFS créé sur la destination | 2049 | TCP |
| VM source Linux → Dépôts de paquets _(optionnel)_ — qemu-guest-agent s'il manque | 80 | TCP |
| VM source Linux → Dépôts de paquets _(optionnel)_ — qemu-guest-agent s'il manque | 443 | TCP |
| Appliance kigrate → vCenter de destination — vMotion entre vCenter : API | 443 | TCP |
| vCenter source → vCenter de destination — vMotion entre vCenter | 443 | TCP |
| Hôtes ESXi source → Hôtes ESXi de destination — vMotion (mémoire de la VM) | 8000 | TCP |
| Hôtes ESXi source → Hôtes ESXi de destination — NFC (copie des disques) | 902 | TCP |
| Appliance kigrate → Destination des sauvegardes _(optionnel)_ — sauvegarde de l'application, SMB 2/3 | 445 | TCP |
| Appliance kigrate → Destination des sauvegardes _(optionnel)_ — sauvegarde de l'application, NFS v3 : portmapper | 111 | TCP |
| Appliance kigrate → Destination des sauvegardes _(optionnel)_ — NFS v3 : mountd (port fixé sur le serveur, 20048 courant) | 20048 | TCP |
| Appliance kigrate → Destination des sauvegardes _(optionnel)_ — sauvegarde de l'application, NFS v3 | 2049 | TCP |
| Appliance kigrate → Destination des sauvegardes _(optionnel)_ — sauvegarde de l'application, SFTP | 22 | TCP |
| Appliance kigrate → Source des mises à jour (release GitHub, miroir HTTPS) _(optionnel)_ — images socle et kigrate, paires signées, attestation ; rien si envoi depuis le poste | 443 | TCP |
| Appliance kigrate → Bases de failles (Debian, OSV) _(optionnel)_ — security-tracker.debian.org, api.osv.dev ; après accord, rien si import par fichier | 443 | TCP |
| Appliance kigrate → Serveur syslog _(optionnel)_ — journaux du système et de la maintenance (kigrate.syslog), nouvelles failles graves | 514 | UDP |
| Appliance kigrate → Serveur d'e-mail _(optionnel)_ — alertes ; port réglable (25, 465 ou 587) | 587 | TCP |
| Appliance kigrate → Connexion Microsoft 365 _(optionnel)_ — login.microsoftonline.com, seulement pour des alertes par un compte Microsoft | 443 | TCP |

**À savoir**

- En test, les contrôles partent du nœud Proxmox (réseau isolé, sans carte physique) : aucun flux de plus à ouvrir.
- Hyper-V n'est pas encore pris en charge : aucun flux Hyper-V.
- Sauvegarde de l'application : un seul type de destination à la fois (SMB, NFS v3 ou SFTP).
- Appliance : le service écoute sur 8443, joignable seulement au travers de la redirection du pare-feu ; aucun port 80, SSH fermé d'usine (accès système).

_Logos : Simple Icons (CC0). Les noms et logos cités sont des marques de leurs propriétaires respectifs, utilisés pour désigner les produits._

_Généré par tools/docs/schema-ports.py à partir de tools/docs/ports_data.py._
