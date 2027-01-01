# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appliance immuable kigrate : ce qui lui est propre. Le moteur root (configuration signée, premier démarrage, socket de la page
« Système immuable », mises en service, console) est commun : ksocle.appliance, jamais recopié ici.

Le service tourne en root : il lit et écrit les disques des VM sources rattachés à chaud à l'appliance (/dev/disk/by-id), et
demande au noyau de les chercher et de les retirer (/sys). Tout le reste du durcissement commun est gardé.

Une migration n'est jamais coupée par un redémarrage planifié ou demandé, aussi longtemps qu'elle avance ; une bascule ou une
annulation retient toujours, même figée : une VM est peut-être arrêtée au milieu."""
import json

from ksocle.appliance import Travail, declarer

# Secondes sans preuve d'avancement (travaux.avance) au-delà desquelles un travail est tenu pour bloqué. Quatre heures : plus long
# que la plus longue suite d'étapes muettes que le moteur laisse aller à son terme (arrêt d'un invité ou script : 2 h ;
# remise à zéro du suivi des blocs après une annulation : 3 h 30, snapshot et consolidation compris).
SANS_AVANCE = 4 * 3600
MIGRATION = {
    'replication': Travail('réplication d\'une VM en cours', 'replication of a VM in progress', SANS_AVANCE),
    'preparation': Travail('préparation d\'une VM en cours', 'preparation of a VM in progress', SANS_AVANCE),
    'test': Travail('test isolé d\'une VM en cours', 'isolated test of a VM in progress', SANS_AVANCE),
    'bascule': Travail('bascule d\'une VM en cours', 'cutover of a VM in progress', None),
    'retour': Travail('annulation d\'une bascule en cours', 'rollback of a cutover in progress', None),
    'confirmation': Travail('confirmation d\'une migration en cours', 'confirmation of a migration in progress', SANS_AVANCE),
    # tâche de vCenter laissée six heures au plus, et le plan qui l'attend
    'vmotion': Travail('vMotion entre vCenter en cours', 'vMotion between vCenter servers in progress', 7 * 3600),
    'plan': Travail('opération d\'un plan de migration en cours', 'migration plan operation in progress', 7 * 3600),
    'correspondances': Travail('création des réseaux et dossiers de la cible en cours', 'creation of the target networks and folders in progress', SANS_AVANCE),
    'disque': Travail('détachement d\'un disque de VM source en cours', 'detachment of a source VM disk in progress', SANS_AVANCE),
    'restauration': Travail('restauration de l\'application en cours', 'application restore in progress', SANS_AVANCE),
}
DISQUES = ('disque d\'une VM source resté rattaché à l\'appliance', 'source VM disk still attached to the appliance')


def disques_rattaches() -> list[str]:
    """Disques autres que le disque système et le disque de données : disques de VM sources rattachés à chaud. La machine
    pourrait démarrer sur l'un d'eux."""
    from ksocle.appliance import moteur as m
    s = m.socle()
    demarrage = (s.etat_initramfs() or {}).get('disque')
    src = m._run(['findmnt', '-n', '-o', 'SOURCE', s.DONNEES]).stdout.strip()
    donnees = m._run(['lsblk', '-n', '-d', '-o', 'PKNAME', src]).stdout.strip() if src.startswith('/dev/') else ''
    if not donnees or not demarrage:
        return []                                       # disques de la machine inconnus : pas de refus à l'aveugle
    liste = json.loads(m._run(['lsblk', '-J', '-d', '-o', 'NAME,TYPE,TRAN']).stdout or '{}').get('blockdevices') or []
    return [x['name'] for x in liste if x.get('type') == 'disk' and x.get('tran') != 'usb'
            and x.get('name') not in (demarrage, donnees, None) and not str(x.get('name')).startswith(('zram', 'loop'))]


def occupe(complet: bool) -> tuple[list, list]:
    from ksocle.appliance import voie
    vus = voie.travaux()[0]
    ici = [(t.fr, t.en) for t in MIGRATION.values() if t.fr in vus]
    # sans travail en cours, un disque resté rattaché ne gêne que le passage par le micrologiciel : le service qui
    # redémarre le détache
    return ici or ([DISQUES] if complet and disques_rattaches() else []), []


declarer(
    nom='kigrate', uid=0, depot='komavil/kigrate', paquet='kigrate', module_ctl='kigrate.cli',
    travaux={**MIGRATION,
             'sauvegarde': Travail('sauvegarde de l\'application en cours', 'application backup in progress', SANS_AVANCE),
             'rapatriement': Travail('rapatriement d\'une sauvegarde en cours', 'backup file retrieval in progress', SANS_AVANCE),
             'envoi': Travail('réception d\'un fichier en cours', 'file upload in progress', 900)},
    intouchables=('bascule', 'retour', 'restauration'),      # sans durée déclarée : 4 h sans avancer (ksocle), comme SANS_AVANCE
    occupe=occupe,
    assouplir={
        'PrivateDevices': ('no', 'disques des VM sources rattachés à chaud, lus et écrits par /dev/disk/by-id'),
        'ProtectKernelTunables': ('no', '/sys inscriptible : recherche et retrait des disques rattachés à chaud'),
        'ExecPaths': ('/usr/bin /usr/sbin /usr/lib /lib -/lib64', 'ssh, sshpass, sftp, smbclient, ping, lsblk, blkid et scripts '
                      'd\'avant et d\'après bascule écrits par l\'administrateur'),
        'TasksMax': ('4096', 'une connexion ssh et ses fils par disque copié'),
        'LimitNOFILE': ('65536', 'disques, connexions ssh et tubes des copies en parallèle')})
