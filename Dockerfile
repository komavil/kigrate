# SPDX-License-Identifier: AGPL-3.0-or-later
# kigrate — image Docker (API + interface HTTPS). Non root, données dans /data (volume), code dans l'image.
# Ce qui marche en conteneur et ce qui exige l'appliance (réplication VMware -> Proxmox par hot-add) : README.md,
# « Docker and Kubernetes ». Construction (GitHub Actions au tag, .github/workflows/image.yml) :
#   docker buildx build --platform linux/amd64,linux/arm64 --build-arg VERSION=<x.y.z> -t kigrate .
# images de base épinglées par empreinte (tag@sha256) ; Dependabot (.github/dependabot.yml) propose les mises à jour
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
ARG VERSION
LABEL org.opencontainers.image.title="kigrate" \
      org.opencontainers.image.description="Virtual machine migration between hypervisors, web interface and API" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.source="https://github.com/komavil/kigrate" \
      org.opencontainers.image.vendor="Gregory Roche"
# Paquets Debian : mêmes dépendances Python que l'appliance (suivies par le Debian Security Tracker) ; ssh pour les
# nœuds Proxmox, ping pour les contrôles, smbclient / sshpass / libnfs14 / zstd pour la sauvegarde (.kbak).
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 python3-fastapi python3-uvicorn python3-pyvmomi python3-cryptography python3-httpx python3-jwt \
      python3-pydantic python3-qrcode python3-zstandard \
      ca-certificates openssh-client iputils-ping smbclient sshpass libnfs14 zstd tzdata \
 && rm -rf /var/lib/apt/lists/*
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/opt/kigrate TZ=Europe/Paris \
    KIGRATE_CONTENEUR=1 KIGRATE_ETC=/data/etc KIGRATE_DONNEES=/data/var HOME=/data/var
COPY server/kigrate/ /opt/kigrate/kigrate/
COPY LICENSE /opt/kigrate/kigrate/LICENSE
COPY conteneur/entrypoint.sh /usr/local/bin/kigrate-entrypoint
RUN test -n "${VERSION}" && echo "${VERSION}" > /opt/kigrate/kigrate/VERSION \
 && find /opt/kigrate -name __pycache__ -prune -exec rm -rf {} + \
 && printf '#!/bin/sh\nexec python3 -P -s -m kigrate.cli "$@"\n' > /usr/local/bin/kigrate-ctl \
 && chmod 755 /usr/local/bin/kigrate-ctl /usr/local/bin/kigrate-entrypoint \
 && groupadd -g 1000 kigrate && useradd -u 1000 -g 1000 -M -d /data/var -s /usr/sbin/nologin kigrate \
 && mkdir -p /data && chown 1000:1000 /data
USER 1000:1000

# 8443 = interface et API (HTTPS, certificat de l'appli dans /data/etc)
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["python3", "-P", "-s", "-m", "kigrate.cli", "sante"]
ENTRYPOINT ["/usr/local/bin/kigrate-entrypoint"]
