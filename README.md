<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kigrate-logo-sombre.svg">
    <img alt="kigrate" src="docs/logo/kigrate-logo-clair.svg" height="64">
  </picture>
</h1>

**by [Komavil](https://komavil.eu)** · [GitHub](https://github.com/komavil) · [YouTube](https://www.youtube.com/@komavil)

**Moves your VMs from VMware to Proxmox VE**, with a short downtime and a way back.
Version 0.0.1-alpha. *[Français](README.fr.md)*

| Migrations | Platforms |
|---|---|
| ![Migrations](docs/images/migrations-en-dark.png) | ![Platforms](docs/images/platforms-en-dark.png) |

## Install

[Latest release](https://github.com/komavil/kigrate/releases)

| System | File |
|---|---|
| VMware | `kigrate-<version>.ova` |
| Proxmox VE, Hyper-V, XCP-ng, KVM, server | `kigrate-<version>-amd64.iso` |
| USB drive, no installation | `kigrate-<version>-usb-amd64.img.xz` |
| Docker | `ghcr.io/komavil/kigrate` |

```sh
curl -fsSLO https://github.com/komavil/kigrate/releases/latest/download/docker-compose.yml
echo KIGRATE_ADRESSE=kigrate.example.org > .env && docker compose up -d
```

## Features

- **Mapping** of networks and storage
- **Copy** while the VM runs
- **Test** in an isolated network
- **Cutover** with the same addresses
- **Rollback** without data loss
- **Groups** of VMs
- **Two-factor codes**, optional
- **Backup**, encrypted, by hand or scheduled
- **Updates** from the interface
- **Theme**: light or dark
- **Languages**: English, French

## Works with

- **Source**: vCenter 7 or 8
- **Target**: Proxmox VE 8 or 9 (ZFS or LVM-thin), or another vCenter

To copy to Proxmox VE, install the OVA on a source ESXi host.

## Documentation

[Network ports](docs/ports.en.md) · [Build](docs/building.md) · [Changelog](CHANGELOG.md)

## License

[AGPL-3.0-or-later](LICENSE) — Gregory Roche and Claude Code.

> **Artificial intelligence is amazing — don't trust it.** Written with the help of an AI: check your backups 😊
