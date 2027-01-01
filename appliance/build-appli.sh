#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# kigrate « système immuable » à deux images : ce script construit l'image de l'APPLI (kigrate, ksocle figé, paquets Debian de
# kigrate, unités), superposée au démarrage à l'image du SOCLE, commune à toutes les appliances et construite à part
# (appliance/socle-immuable/construction/build-socle.sh). Services natifs systemd : kigrate (root enfermé, il lit et écrit les
# disques rattachés à chaud), kigrate-socle (moteur root, socket local). Documentation : docs/systeme-immuable.md ; appliance/socle-immuable/README.md, « Deux images ».
#
# Usage (root, via sudo : la signature se fait sous le compte appelant) :
#   sudo appliance/build-appli.sh image <version> --socle DIR [--socle-precedent DIR] {--signature GNUPGHOME | --sans-signature}
#                                 [--out DIR]
#       image de l'appli construite sur le socle publié de DIR → dist/appli-<v>/ : kigrate_<v>_<uuid>.appli.raw,
#       .appli-verity.raw, kigrate_<v>.manifeste(.sig), couche.env, paquets-kigrate-<v>.txt
#       --socle-precedent  socle d'avant : l'image accepte les deux (mise à jour de l'appli avant celle du socle)
#       --sans-signature   manifeste signé plus tard (flux GitHub : travail séparé, environnement protégé)
#       --cles-essai DIR   essai (flux GitHub sans secret) : kigrate.gpg et socle.gpg de DIR, clés publiques jetables, remplacent
#                          celles du dépôt ; livrables nommés kigrate-essai-…, avec ESSAI.txt, jamais à publier
#       --phrase-fd N      phrase de passe de la clé lue (une ligne) sur le descripteur N au lieu du clavier (0 avec sudo)
#   sudo appliance/build-appli.sh livrables <version> --socle DIR [--appli DIR] {--signature GNUPGHOME | --sans-signature}
#                                 [--out DIR] [--formats iso,ova,usb]
#       livrables assemblés à partir des deux images signées, sans rien reconstruire → dist/livrables-<v>/ :
#         kigrate-<v>.ova                    VM EFI : disque système 8 Gio + disque de données 32 Gio (à la demande)
#         kigrate-<v>-amd64.iso              installation EFI (serveur physique, Proxmox VE, Hyper-V, KVM, XCP-ng)
#         kigrate-<v>-usb-amd64.img.xz       appliance complète sur clé USB
#         kigrate-<v>-usb-arm64.img.xz       socle arm64 : ce seul livrable (Raspberry Pi), avec --formats usb
#         SHA256SUMS(.gpg)
# Entre les deux : paire (socle, appli) ajoutée à dist/appli-<v>/kigrate.paires par
# appliance/socle-immuable/outils/paires.py, puis signée ; refus des livrables sans elle.
# Paquets hôtes : squashfs-tools zstd fdisk dosfstools e2fsprogs xorriso mtools qemu-utils xz-utils gnupg curl kmod
set -euo pipefail
umask 022
ICI="$(cd "$(dirname "$0")" && pwd)"
RACINE="$(cd "$ICI/.." && pwd)"
SOCLE="$ICI/socle-immuable"
CLE="$ICI/socle/kigrate-publication.gpg"
CLE_SOCLE="$ICI/socle/socle-publication.gpg"
ETAPE="${1:-}"
case "$ETAPE" in image|livrables) shift ;; *) echo "usage : $0 image|livrables <version> …" >&2; exit 2 ;; esac
V="${1:?version attendue (ex. 1.7.1)}"; shift
[[ "$V" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc))?$ ]] || { echo "version x.y.z ou x.y.z-alpha attendue" >&2; exit 2; }
SIGN="" SANS=0 PHRASE_FD="" OUT="" DSOCLE="" PREC="" DAPPLI="" ESSAI="" FORMATS=iso,ova,usb
while [ $# -gt 0 ]; do
  case "$1" in
    --signature) SIGN="$2"; shift 2 ;;
    --sans-signature) SANS=1; shift ;;
    --phrase-fd) PHRASE_FD="$2"; shift 2 ;;
    --socle) DSOCLE="$2"; shift 2 ;;
    --socle-precedent) PREC="$2"; shift 2 ;;
    --appli) DAPPLI="$2"; shift 2 ;;
    --cles-essai) ESSAI="$2"; shift 2 ;;
    --formats) FORMATS="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    *) echo "option inconnue : $1" >&2; exit 2 ;;
  esac
done
# construction d'essai : clés jetables à la place des clés de publication ; contrôles de signature inchangés
[ -z "$ESSAI" ] || { ESSAI="$(cd "$ESSAI" && pwd)"; CLE="$ESSAI/kigrate.gpg"; CLE_SOCLE="$ESSAI/socle.gpg"; }
[ "$(id -u)" = 0 ] || { echo "à lancer en root (sudo)" >&2; exit 1; }
[ -n "${SUDO_USER:-}" ] || { echo "lancer par sudo (signature sous le compte appelant)" >&2; exit 1; }
[ "$SANS" = 1 ] || [ -d "$SIGN" ] || { echo "--signature <GNUPGHOME> requis (clé de signature des images, hors dépôt)" >&2; exit 2; }
[ -f "$DSOCLE/socle.env" ] || { echo "--socle <dossier des fichiers publiés du socle> requis" >&2; exit 2; }
# architecture : celle du socle ; construction native seulement (contrôlée par construire-couche.sh et construire.sh)
ARCH="$(sed -n 's/^ARCH=//p' "$DSOCLE/socle.env" | tr -d '"')"; ARCH="${ARCH:-amd64}"
case "$ARCH" in amd64) SUFFIXE="" ROUES=x86_64 ;; arm64) SUFFIXE="-arm64" ROUES=aarch64 ;; *) echo "architecture du socle inconnue : $ARCH" >&2; exit 2 ;; esac
# l'appli scelle le mot de passe de l'appliance dans le socle (0.0.2) : sur un socle d'avant, elle ne démarrerait pas bien
for d in "$DSOCLE" ${PREC:+"$PREC"}; do
  sv="$(sed -n 's/^VERSION=//p' "$d/socle.env" | tr -d '"')"
  [ "$(printf '%s\n' 0.0.2 "$sv" | sort -V | head -1)" = 0.0.2 ] || { echo "socle $sv ($d) : socle 0.0.2 au moins requis" >&2; exit 2; }
done
[ -x "$SOCLE/construction/construire-couche.sh" ] || { echo "socle absent : $SOCLE" >&2; exit 1; }
[ -s "$CLE" ] || { echo "clé publique absente : appliance/socle/kigrate-publication.gpg (clé de publication à exporter, voir docs/systeme-immuable.md)" >&2; exit 1; }
[ -s "$CLE_SOCLE" ] || { echo "clé publique du socle absente : appliance/socle/socle-publication.gpg" >&2; exit 1; }
# clé protégée par une phrase de passe (demandée ici, jamais passée en argument ; revue de sécurité S2-01)
PHRASE=""
if [ -n "$PHRASE_FD" ]; then
  [[ "$PHRASE_FD" =~ ^[0-9]$ ]] || { echo "--phrase-fd : descripteur 0 à 9 attendu" >&2; exit 2; }
  IFS= read -r PHRASE <&"$PHRASE_FD" || true
  [ -n "$PHRASE" ] || { echo "--phrase-fd $PHRASE_FD : aucune phrase de passe lue" >&2; exit 2; }
  exec </dev/null
fi
gpg_signer() {   # $1 = fichier, $2 = signature ; phrase de passe au clavier, ou par un tube (--phrase-fd)
  if [ -n "$PHRASE" ]; then
    runuser -u "$SUDO_USER" -- gpg --homedir "$SIGN" --batch --yes --pinentry-mode loopback --passphrase-fd 3 \
      --detach-sign --output "$2" "$1" 3< <(printf '%s\n' "$PHRASE")
  else
    runuser -u "$SUDO_USER" -- gpg --homedir "$SIGN" --yes --pinentry-mode loopback --detach-sign --output "$2" "$1"
  fi
}
signer() {   # $1 = fichier, $2 = signature
  gpg_signer "$1" "$2"
  gpgv --keyring "$CLE" "$2" "$1"
}

if [ "$ETAPE" = livrables ]; then
  A="${DAPPLI:-$RACINE/dist/appli-$V}"
  OUT="${OUT:-$RACINE/dist/livrables-$V}"
  for f in "kigrate_$V.manifeste" "kigrate_$V.manifeste.sig" kigrate.paires kigrate.paires.sig; do
    [ -s "$A/$f" ] || { echo "$A/$f absent (image signée et paire validée requises)" >&2; exit 1; }
  done
  PAIRE="$(sed -n 's/^VERSION=//p' "$DSOCLE/socle.env" | head -1):$V"
  grep -qx "COURANTE=$PAIRE" "$A/kigrate.paires" || { echo "kigrate.paires : la paire courante n'est pas $PAIRE" >&2; exit 1; }
  install -d "$OUT"
  "$SOCLE/construction/construire.sh" assembler --socle "$DSOCLE" --cle-socle "$CLE_SOCLE" --appli "$A" --sortie "$OUT" --formats "$FORMATS" \
    --ovf "$ICI/ovf.py" --disque-go 8 --donnees-go 32 --usb-go 16
  mv "$OUT/kigrate-$V$SUFFIXE.SHA256SUMS" "$OUT/SHA256SUMS"
  # page qui prépare le fichier de setup : publiée avec l'ISO et l'OVA, sous les mêmes empreintes signées
  python3 -I "$RACINE/server/kigrate/_vendor/ksocle/page_setup/generer.py" "$ICI/setup/setup.json" --version "$V" --sortie "$OUT/kigrate-setup.html"
  (cd "$OUT" && sha256sum kigrate-setup.html >> SHA256SUMS)
  if [ -n "$ESSAI" ]; then
    printf '%s\n' "Construction d'essai : images signées par des clés jetables. Ne pas publier, ne pas garder en service :" \
      "aucune mise à jour publiée ne sera acceptée par cette appliance." > "$OUT/ESSAI.txt"
    for f in "$OUT/kigrate-"*; do mv "$f" "$OUT/kigrate-essai-${f##*/kigrate-}"; done
    sed -i 's/  kigrate-/  kigrate-essai-/' "$OUT/SHA256SUMS"
    (cd "$OUT" && sha256sum --quiet -c SHA256SUMS)
  fi
  chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
  # livrables signés aussi : l'OVA porte les clés publiques des mises à jour, son origine se vérifie (S2-05)
  [ "$SANS" = 1 ] || signer "$OUT/SHA256SUMS" "$OUT/SHA256SUMS.gpg"
  chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
  cat "$OUT/SHA256SUMS"
  exit 0
fi

for c in mksquashfs zstd gpg gpgv modinfo; do
  command -v "$c" >/dev/null || { echo "$c absent (voir les paquets hôtes en tête du script)" >&2; exit 1; }
done
[ "$(cat "$RACINE/server/kigrate/VERSION")" = "$V" ] || { echo "server/kigrate/VERSION différente de $V" >&2; exit 2; }
KSOCLE="$(sed -n '1s/^ksocle-\([0-9.]*\)-py3-none-any\.whl$/\1/p' "$RACINE/server/kigrate/_vendor/KSOCLE")"
[[ "$KSOCLE" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version de ksocle illisible (server/kigrate/_vendor/KSOCLE)" >&2; exit 2; }
OUT="${OUT:-$RACINE/dist/appli-$V}"
BUILD="${KIGRATE_BUILD_DIR:-/var/tmp/kigrate-build}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$RACINE" log -1 --format=%ct 2>/dev/null || date +%s)}"
# provenance : l'image signée contient exactement le commit annoncé (À propos, AGPL § 13) ; arbre de travail propre
# exigé, code extrait par git archive (jamais un fichier modifié ou non suivi ; revue de sécurité S2-04)
COMMIT="$(git -C "$RACINE" rev-parse --short=12 HEAD 2>/dev/null)" || { echo "dépôt git requis (provenance de l'image)" >&2; exit 2; }
SALE="$(git -C "$RACINE" status --porcelain --untracked-files=all -- server appliance LICENSE)"
[ -z "$SALE" ] || { printf 'modifications non commitées (commiter ou retirer avant de construire) :\n%s\n' "$SALE" >&2; exit 2; }

# dossier de travail root 0700, ni lien ni dossier créé d'avance par un autre compte (/var/tmp est partagé ; revue de
# sécurité S2-03)
[ ! -L "$BUILD" ] || { echo "$BUILD : lien symbolique refusé" >&2; exit 1; }
[ ! -e "$BUILD" ] || [ "$(stat -c %u "$BUILD")" = 0 ] || { echo "$BUILD : appartient à un autre compte, refusé" >&2; exit 1; }
install -d -m 0700 -o root -g root "$BUILD"
[ ! -L "$BUILD" ] && [ "$(stat -c %u:%a "$BUILD")" = "0:700" ] || { echo "$BUILD : dossier root 0700 attendu" >&2; exit 1; }
install -d "$OUT"
OUT="$(cd "$OUT" && pwd)"
W="$(mktemp -d "$BUILD/appli.XXXXXX")"
C="$W/couche"
R="$C/racine"
FINI=""
nettoyer() {
  set +e
  "$SOCLE/construction/construire-couche.sh" demonter --travail "$C"
  if [ -n "$FINI" ]; then rm -rf --one-file-system "$W"; else echo "échec : dossier de travail conservé pour diagnostic dans $W" >&2; fi
}
trap nettoyer EXIT
install -d "$C"

# moteur commun pris dans ksocle, jamais recopié ici ; crochets du socle tous déclarés
(cd "$RACINE/server/kigrate/_vendor" && python3 -B -P -s -c 'import sys; sys.path.insert(0, "."); from ksocle.appliance import controle; sys.exit(controle.main(sys.argv[1:]))' "$RACINE") || exit 1

echo "== paquet kigrate $V (code servi aussi par l'appliance : AGPL-3.0 § 13, page « À propos »)"
S="$W/stage/kigrate"
install -d "$S" "$W/src"
git -c safe.directory="$RACINE" -C "$RACINE" archive --format=tar HEAD -- server/kigrate appliance/kigrate_socle | tar -x --no-same-owner -C "$W/src"
[ -z "$(find "$W/src" ! -type f ! -type d -print -quit)" ] || { echo "sources : lien ou fichier spécial refusé" >&2; exit 1; }
cp -r "$W/src/server/kigrate" "$S/kigrate"
cp "$RACINE/LICENSE" "$S/LICENSE"
cp "$RACINE/LICENSE" "$S/kigrate/LICENSE"
echo "$V" > "$S/VERSION"
echo "$COMMIT" > "$S/COMMIT"
install -d "$W/stage/kigrate-socle"
cp -r "$W/src/appliance/kigrate_socle" "$W/stage/kigrate-socle/kigrate_socle"
find "$W/stage" -name __pycache__ -prune -exec rm -rf {} +
chmod -R u=rwX,go=rX "$W/stage"

echo "== paquets Debian de kigrate, sur l'image du socle"
"$SOCLE/construction/construire-couche.sh" monter --socle "$DSOCLE" --travail "$C" --cle-socle "$CLE_SOCLE"
# compte à numéro fixe posé avant les paquets : leurs scripts d'installation le reprennent
install -m 0644 "$ICI/sysusers.d/kigrate.conf" "$R/usr/lib/sysusers.d/kigrate.conf"
chroot "$R" systemd-sysusers /usr/lib/sysusers.d/kigrate.conf
# seulement ce que le socle n'a pas (il fournit déjà fastapi, uvicorn, pydantic, cryptography, qrcode, zstandard, zstd,
# nftables, ping, lsblk et blkid, open-vm-tools, rsyslog…) : hyperviseurs (pyvmomi, httpx), module exigé par l'administration
# commune (jwt), nœuds Proxmox (openssh-client), sauvegardes .kbak (smbclient, libnfs14, sshpass pour SFTP). Les disques sont
# lus et écrits par kigrate lui-même : aucun outil de conversion à livrer. Aucun module noyau : le contrôleur PVSCSI des
# disques rattachés à chaud (vmw_pvscsi) vient du noyau du socle
PAQUETS="python3-pyvmomi python3-httpx python3-jwt openssh-client smbclient libnfs14 sshpass"
chroot "$R" env DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 apt-get install -y --no-install-recommends $PAQUETS

echo "== kigrate dans l'image"
cp -a "$W/stage/kigrate" "$R/usr/lib/kigrate"
cp -a "$W/stage/kigrate-socle" "$R/usr/lib/kigrate-socle"
# compléments de l'appli à l'unité de son service ; les unités communes sont fabriquées dans l'image (configurer-systeme.sh)
for u in "$ICI"/systemd/kigrate.service.d/*.conf; do [ ! -e "$u" ] || install -D -m 0644 "$u" "$R/etc/systemd/system/kigrate.service.d/$(basename "$u")"; done
# SSH_ASKPASS du dépôt de la clé de l'appliance sur un nœud Proxmox : dans l'image vérifiée (données montées noexec)
install -m 0755 "$ICI/askpass" "$R/usr/lib/kigrate/askpass"
install -m 0755 "$ICI/kigrate-ctl" "$R/usr/sbin/kigrate-ctl"
install -m 0644 "$ICI/nftables.conf" "$R/etc/nftables.conf"
# résolution de noms locale seulement : ni LLMNR ni mDNS (5355, 5353), absents du tableau des ports
install -d "$R/etc/systemd/resolved.conf.d"
printf '[Resolve]\nLLMNR=no\nMulticastDNS=no\n' > "$R/etc/systemd/resolved.conf.d/kigrate.conf"
# logo, nom et couleur de l'appli à l'écran de la machine (outils/ecran-appli.py du socle)
for i in demarrage accueil nom couleur; do install -D -m 0644 "$ICI/ecran/$i.png" "$R/usr/share/plymouth/themes/socle/$i.png"; done
sed "s/@VERSION@/$V/" "$ICI/socle/app.conf" > "$W/app.conf"
install -m 0644 "$W/app.conf" "$R/usr/lib/socle-immuable/app.conf"
# failles connues examinées une par une (page Sécurité, KIGRATE_VEX)
install -D -m 0644 "$ICI/vex.cdx.json" "$R/usr/share/kigrate/vex.cdx.json"
install -m 0755 "$ICI/configurer-systeme.sh" "$R/tmp/configurer-systeme.sh"
chroot "$R" sh /tmp/configurer-systeme.sh "$V"
rm -f "$R/tmp/configurer-systeme.sh"

echo "== contrôles bloquants de l'image"
RESTE="$(chroot "$R" dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' | grep -E '^ii +((unattended-upgrades|gcc|g\+\+|cpp|binutils|make|dpkg-dev|libc6-dev|linux-libc-dev|dkms|build-essential|python3-pip|python3-dev|docker\.io|docker-ce|containerd|podman)(-[0-9.]+)?(-x86-64-linux-gnu)?|linux-headers(-.*)?)$' || true)"
[ -z "$RESTE" ] || { echo "paquets interdits dans l'image : $RESTE" >&2; exit 1; }
for f in /usr/bin/login /usr/bin/sudo /etc/pam.d/login /usr/sbin/kigrate-ctl /usr/lib/kigrate/askpass /usr/lib/kigrate/kigrate/main.py \
         /usr/lib/kigrate/kigrate/_vendor/ksocle/__init__.py /usr/lib/kigrate-socle/kigrate_socle/__init__.py \
         /usr/lib/kigrate/kigrate/_vendor/ksocle/appliance/moteur.py /usr/lib/socle-immuable/socle.py /usr/sbin/rsyslogd /usr/sbin/nft \
         /usr/bin/openssl /usr/bin/ssh /usr/bin/ssh-keygen /usr/bin/ssh-keyscan /usr/bin/sftp /usr/bin/smbclient /usr/bin/sshpass \
         /usr/bin/ping /usr/bin/lsblk /usr/sbin/blkid /usr/bin/vmware-rpctool; do
  [ -e "$R$f" ] || { echo "image : $f absent" >&2; exit 1; }
done
# aucun exécutable setuid ajouté au socle
SUID="$(find "$C/haut" -xdev -type f -perm /6000 2>/dev/null || true)"
[ -z "$SUID" ] || { echo "exécutable setuid ajouté : $SUID" >&2; exit 1; }
# le noyau du socle porte le contrôleur des disques rattachés à chaud (VMware : amd64 seulement)
[ "$ARCH" != amd64 ] || chroot "$R" sh -c 'modinfo -k "$(ls /lib/modules | sort -V | tail -1)" vmw_pvscsi >/dev/null' || { echo "socle : module vmw_pvscsi absent" >&2; exit 1; }
# durcissement du service (jamais affaibli sans le voir ici ; écarts et leurs raisons : appliance/kigrate_socle)
for l in NoNewPrivileges=yes ProtectSystem=strict CapabilityBoundingSet= AmbientCapabilities= \
         "NoExecPaths=/ -/usr/lib/klibc" PrivateTmp=yes RestrictSUIDSGID=yes SystemCallFilter=@system-service MemoryDenyWriteExecute=yes \
         Requires=nftables.service; do
  grep -qx "$l" "$R/etc/systemd/system/kigrate.service" || { echo "kigrate.service : $l absent" >&2; exit 1; }
done
# code de l'appli importable avec les paquets de l'image
chroot "$R" /bin/sh -c 'd=$(mktemp -d) && cd /usr/lib/kigrate && KIGRATE_DONNEES=$d KIGRATE_NO_WORKERS=1 PYTHONPATH=/usr/lib/kigrate python3 -B -c "import kigrate, kigrate.main; assert kigrate.__version__ == \"'"$V"'\", kigrate.__version__" && rm -rf "$d"' \
  || { echo "image : kigrate $V non importable" >&2; exit 1; }
# bibliothèque commune embarquée : chaque fichier identique à celui de la roue publiée (RECORD)
chroot "$R" python3 -B -P -c 'import sys; sys.path.insert(0, "/usr/lib/kigrate/kigrate/_vendor"); import ksocle; r = ksocle.integrite(); sys.exit(0 if r["ok"] else str(r["ecarts"])[:500])' \
  || { echo "image : ksocle différent de la roue publiée" >&2; exit 1; }
chroot "$R" /usr/sbin/kigrate-ctl version | grep -qxF "$V" \
  || { echo "image : kigrate-ctl ne rend pas la version $V" >&2; exit 1; }
[ -z "$(ls -A "$R/etc/ssh" 2>/dev/null | grep ssh_host_ || true)" ] || { echo "clé d'hôte SSH dans l'image" >&2; exit 1; }
[ ! -s "$R/etc/machine-id" ] || { echo "machine-id non vide" >&2; exit 1; }
chroot "$R" systemctl is-enabled kigrate.service kigrate-premier.service kigrate-socle.service \
  kigrate-socle-config.service nftables.service socle-sain.service socle-integrite.timer >/dev/null
for u in apt-daily.timer apt-daily-upgrade.timer; do
  [ "$(chroot "$R" systemctl is-enabled "$u" 2>/dev/null || true)" != enabled ] || { echo "$u activé" >&2; exit 1; }
done
chroot "$R" nft -c -f /etc/nftables.conf || { echo "nftables.conf refusé par nft" >&2; exit 1; }

echo "== image, empreinte, manifeste"
# aucun module noyau : l'image accepte les socles suivants de la même série x.y, tant que leur niveau de compatibilité
# (SYSEXT_LEVEL) et les fichiers repris ne changent pas. Un nouveau socle se publie donc sans reconstruire kigrate : la
# paire est essayée au banc, puis ajoutée à la liste signée.
SVER="$(sed -n 's/^VERSION=//p' "$DSOCLE/socle.env" | head -1)"
"$SOCLE/construction/construire-couche.sh" finir --travail "$C" --app kigrate --socle-max "${SVER%.*}.999" --label KIGRATE --version "$V" --ksocle "$KSOCLE" \
  --sortie "$OUT" --repris "$ICI/socle/repris" --cle-socle "$CLE_SOCLE" ${PREC:+--socle-precedent "$PREC"}
chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
if [ "$SANS" = 1 ]; then echo "manifeste NON SIGNÉ (--sans-signature)"
else signer "$OUT/kigrate_$V.manifeste" "$OUT/kigrate_$V.manifeste.sig"; fi
FINI=1
ls -la "$OUT"
