<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kigrate-logo-sombre.svg">
    <img alt="kigrate" src="docs/logo/kigrate-logo-clair.svg" height="64">
  </picture>
</h1>

**by [Komavil](https://komavil.eu)** · [GitHub](https://github.com/komavil) · [YouTube](https://www.youtube.com/@komavil)

**Passe vos VM de VMware à Proxmox VE**, avec une coupure courte et un retour possible.
Version 0.0.1-alpha. *[English](README.md)*

| Migrations | Plateformes |
|---|---|
| ![Migrations](docs/images/migrations-fr-dark.png) | ![Plateformes](docs/images/platforms-fr-dark.png) |

## Installation

[Dernière version](https://github.com/komavil/kigrate/releases)

| Système | Fichier |
|---|---|
| VMware | `kigrate-<version>.ova` |
| Proxmox VE, Hyper-V, XCP-ng, KVM, serveur | `kigrate-<version>-amd64.iso` |
| Clé USB, sans installation | `kigrate-<version>-usb-amd64.img.xz` |
| Docker | `ghcr.io/komavil/kigrate` |

```sh
curl -fsSLO https://github.com/komavil/kigrate/releases/latest/download/docker-compose.yml
echo KIGRATE_ADRESSE=kigrate.example.org > .env && docker compose up -d
```

## Fonctions

- **Correspondance** des réseaux et stockages
- **Copie** pendant que la VM tourne
- **Essai** dans un réseau isolé
- **Bascule** avec les mêmes adresses
- **Retour** sans perte
- **Groupes** de VM
- **Double authentification** en option
- **Sauvegarde** chiffrée, à la main ou planifiée
- **Mises à jour** depuis l'interface
- **Thème** : clair ou sombre
- **Langues** : français, anglais

## Compatible avec

- **Source** : vCenter 7 ou 8
- **Cible** : Proxmox VE 8 ou 9 (ZFS ou LVM-thin), ou un autre vCenter

Pour copier vers Proxmox VE, installer l'OVA sur un ESXi de la source.

## Documentation

[Ports réseau](docs/ports.md) · [Construction](docs/building.md) · [Versions](CHANGELOG.md)

## Licence

[AGPL-3.0-or-later](LICENSE) — Gregory Roche et Claude Code.

> **L'intelligence artificielle est formidable, ne lui faites pas confiance.** Écrit avec l'aide d'une IA : vérifiez vos sauvegardes 😊
