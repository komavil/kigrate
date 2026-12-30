#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Démarrage de kigrate dans l'image Docker : dossiers de données, certificat HTTPS de l'appli au premier démarrage
# (autosigné, SAN = KIGRATE_ADRESSE et KIGRATE_NOMS ; remplaçable par un certificat propre dans /data/etc/tls.crt et
# tls.key), puis le service sur 8443. Console : docker compose exec kigrate kigrate-ctl enroll-code | reset-admin.
set -eu
umask 077
mkdir -p "$KIGRATE_ETC" "$KIGRATE_DONNEES"
if [ ! -s "$KIGRATE_ETC/tls.crt" ] || [ ! -s "$KIGRATE_ETC/tls.key" ]; then
  : "${KIGRATE_ADRESSE:?KIGRATE_ADRESSE (adresse IP ou nom DNS de kigrate vu par les navigateurs) requise}"
  # shellcheck disable=SC2086
  python3 -P -s -m kigrate.cli tls "$KIGRATE_ADRESSE" ${KIGRATE_NOMS:-}
fi
if [ "$#" -gt 0 ]; then
  exec python3 -P -s -m kigrate.cli "$@"
fi
exec python3 -P -s -m kigrate.cli serve --host 0.0.0.0 --port 8443
