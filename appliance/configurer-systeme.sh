#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Réglages de l'image de l'appli kigrate, exécutés dans la racine de construction (chroot, socle dessous) par
# build-appli.sh. Usage : configurer-systeme.sh <version>
# Tout ce qui est écrit ici part dans l'image de l'appli : seulement des fichiers à elle. Les fichiers du socle qu'elle
# remplace sont ceux de socle/repris ; nom, fuseau, réseau et /etc/hosts viennent de la configuration signée, appliquée
# à chaque démarrage (kigrate-socle-config). Comptes : sysusers.d/kigrate.conf.
set -e
V="$1"
chown -R root:root /usr/lib/kigrate /usr/lib/kigrate-socle /etc/nftables.conf
chmod -R u=rwX,go=rX /usr/lib/kigrate /usr/lib/kigrate-socle
chmod 644 /etc/nftables.conf
chmod 755 /usr/lib/kigrate/askpass
# contrôleur PVSCSI chargé au démarrage : les disques rattachés à chaud arrivent sur le bus 1 (module du noyau du
# socle, absent en arm64 : VMware n'existe qu'en amd64 ici)
[ "$(dpkg --print-architecture)" != amd64 ] || printf 'vmw_pvscsi\n' > /etc/modules-load.d/kigrate.conf
# état de l'appli (persistant : disque de données, SOCLE_PERSISTE) ; droits remis à chaque démarrage par kigrate-premier
mkdir -p /etc/kigrate /var/lib/kigrate /var/lib/kigrate-coupure
chmod 700 /etc/kigrate /var/lib/kigrate-coupure
chmod 755 /var/lib/kigrate
# unités communes (service, moteur root, configuration, coupure sur faille) fabriquées par ksocle : la commande rend celles à activer
UNITES="$(kigrate-ctl unites /etc/systemd/system)"
systemctl enable $UNITES nftables.service
chown root:root /etc/systemd/system/kigrate*
chmod 644 /etc/systemd/system/kigrate*.service /etc/systemd/system/kigrate*.path /etc/systemd/system/kigrate*.timer
# bannière : /etc/issue minimal, le détail (adresse, empreinte, compte, code de premier accès, secours) est écrit par
# kigrate-premier dans /etc/issue.d/kigrate.issue
# sans numéro de version : /etc n'est pas remplacé par la voie « services », un fichier changé ici l'écarterait à chaque version
printf '\nkigrate \\l\n' > /etc/issue
mkdir -p /etc/issue.d
printf '\nInterface : https://\\4/\n\n' > /etc/issue.d/kigrate.issue
echo "$V" > /usr/lib/kigrate/VERSION
