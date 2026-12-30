# SPDX-License-Identifier: AGPL-3.0-or-later
"""repli — moteur de réplication incrémentale commun à kigrate et kastel.

Bibliothèque partagée, sans dépendance vers l'une ou l'autre appli (ni base, ni configuration, ni journal) : chaque
appli en garde une copie figée (kigrate : ce dossier, source de vérité ; kastel : server/kastel/_vendor/repli,
copiée par kastel/tools/vendre-repli.sh et contrôlée par un test). Corriger ici, puis recopier : jamais dans la copie.

Contenu :
- zones.py  : algèbre des zones d'un disque (fusion, complément, intersection, découpage) ;
- cbt.py    : suivi des blocs modifiés de vSphere (QueryChangedDiskAreas par pages, activation, validité du changeId) ;
- flux.py   : flux de blocs KGR1 (encodage, décodage, empreinte) et copie locale d'un disque vers un autre ;
- garde.py  : verrou de démarrage d'une VM (AuthorizationManager.DisableMethods / EnableMethods) ;
- agent.py  : écrivain du flux côté cible (mandataire distant, disque rattaché seulement) ;
- cycle.py  : cycle d'une réplique (synchro, test, bascule, annulation avec réplication inverse, confirmation) et
              invariant « jamais allumée des deux côtés ».

pyVmomi n'est importé que par les fonctions qui en ont besoin (cbt.disques_snapshot, cbt.activer_cbt) : le reste
s'essaie sans vCenter."""

VERSION = '1.2.0'
