# PodMesh Bare-Metal Appliance Installer (`podmesh-installer`) — v2.5.6

[**🤖 AI-First Headless Install & Config**](AI_INSTALL_AND_CONFIG.md) · [Intent](INTENT.md) · [Law](LAW.md) · [Lineage](LINEAGE.md) · [Agents](AGENTS.md)

Autonomous Bare-Metal & Cross-Platform **Debian 13 ("Trixie") Appliance Installer** for **PodMesh / SHAPER OS v1.15**, featuring a **100% `#![forbid(unsafe_code)]` Safe-Rust Unix-Socket Installer Daemon (`podmesh-installerd` on `/run/podmesh/installer.sock` with `SO_PEERCRED` caller authentication and two-step `plan` -> `apply(plan_hash)` confirmation)** for autonomous AI agents (see **[`AI_INSTALL_AND_CONFIG.md`](AI_INSTALL_AND_CONFIG.md)**), **MeshFS FastCDC / BLAKE3 & Atomic Chunk Pools**, **Dual-Hub WireGuard network provisioning without SPOF**, a deterministic **QEMU/KVM + SPICE + QMP automation testbench**, and an optional Flutter Linux GUI wizard.

---

## Signed Debian 13 (Trixie) APT Installation (`deb.xavdp.pro`)

Install `podmesh-installer` from our OpenPGP-signed APT repository (`870B 1386 5A81 810E 1910 9668 A7DE 52F6 2814 551B`):

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://deb.xavdp.pro/keys/xavdp-archive-keyring.gpg \
  | sudo tee /etc/apt/keyrings/xavdp.gpg > /dev/null
sudo chmod 0644 /etc/apt/keyrings/xavdp.gpg
printf '%s\n' 'deb [signed-by=/etc/apt/keyrings/xavdp.gpg] https://deb.xavdp.pro/podmesh trixie-stable main' \
  | sudo tee /etc/apt/sources.list.d/podmesh.list
sudo apt update && sudo apt install -y podmesh-installer
```

---

## Architecture Overview

```text
podmesh-installer/
├── backend/
│   ├── Cargo.toml                   # Safe-Rust podmesh-installerd crate (v2.5.6, #![forbid(unsafe_code)])
│   └── src/
│       ├── lib.rs                   # SO_PEERCRED, 2-step plan/apply, sysfs/mountinfo/Btrfs/ZFS guards, signed EFI PE/COFF verifier
│       ├── main.rs                  # podmesh-installer-cli
│       └── bin/podmesh-installerd.rs# Authoritative AF_UNIX JSON installer daemon (/run/podmesh/installer.sock)
├── packaging/
│   ├── build-deb-installer.sh       # Debian package builder (v2.5.6)
│   ├── shaper-btrfs-generation-switch # Crash-recoverable transactional 3-subvolume generation switcher
│   └── shaper-generation-recover.service # Early-boot systemd recovery unit
├── podmesh_installer_ui/            # Native Flutter Linux Desktop GUI (v2.5.6+1)
│   ├── lib/main.dart                # 4-step dark-mode appliance installation wizard
│   ├── linux/                       # GTK/C++ Linux runner for Debian 13 Live ISO
│   └── pubspec.yaml
└── qemu-spice-test/
    └── qemu_spice_harness.py        # Dual-disk VirtIO QEMU + SPICE (:5930) + QMP harness
```

---

## Canonical Storage & Partitioning Layout (`podmesh-pool`)

When `podmesh-installerd` executes `plan` and `apply(plan_hash)`, each target disk is verified against active system mounts (`/proc/self/mountinfo` `major:minor` + `/sys/dev/block/<maj>:<min>` + `slaves/*`, active Btrfs `/sys/fs/btrfs/*/devices/*`, and fail-closed rejection of active ZFS or unknown `major == 0` pooled mounts) and formatted with a 3-partition GPT layout and a Btrfs pool configured with the selected RAID profile (`RAID1` default, `RAID0`, `RAID10`, `RAID5`, `RAID6`, or `SINGLE`):

1. **Partition 1 — EFI System Partition (`PODMESH-EFI`)**: `1024 MiB` FAT32 (`mkfs.vfat -F 32 -n PODMESH_EFI`), populated with the verified signed x86_64 UEFI PE32+ Authenticode bootloader (`/EFI/BOOT/BOOTX64.EFI` and `/EFI/podmesh/grubx64.efi` + `/EFI/podmesh/grub.cfg`).
2. **Partition 2 — `/boot` (`PODMESH-BOOT`)**: `2048 MiB` `ext4` (`mkfs.ext4 -F -L PODMESH_BOOT`).
3. **Partition 3 — Btrfs Appliance Pool (`PODMESH-BTRFS`, `LABEL=podmesh-pool`)**: Remainder of disks, mounted with filesystem-wide `compress=zstd:3` (which sets the active numeric `zstd` level `3` on mainline Linux 6.12) and containing the **8 canonical sibling Btrfs subvolumes** directly under top-level `subvolid=5`:
   - `@` mounted at `/.btrfs-toplevel` (`compression=zstd` property) — Operator staging subvolume.
   - `@var` mounted at `/var` (`compression=zstd` property) — System logs, package state, and rollback-immune `/var/lib/shaper-fencing`.
   - `@meshfs` mounted at `/meshfs` (`compression=zstd` property) — Mounted MeshFS namespace projection.
   - `@root` mounted at `/` (`compression=zstd` property) — Debian 13 root filesystem.
   - `@var_shaper` mounted at `/var/lib/shaper` (`compression=zstd` property) — SHAPER Spaces and organelle state.
   - `@mariadb_hot` mounted at `/var/lib/mysql` (`none`, `nodatacow` `+C` verified via `chattr +C`, `lsattr -d`, and absent `btrfs.compression`) — MariaDB hot storage.
   - `@meshfs_cas` mounted at `/var/lib/meshfs` (`compression=zstd` property) — 4 MiB BLAKE3 Content-Addressable Storage pool.
   - `@pmbs_backups` mounted at `/var/lib/pmbs` (`compression=zstd` property) — Deduplicated PMBS encrypted backup store.

---

## Quick Start

### 1. Build and Run the Safe-Rust Installer Daemon (`podmesh-installerd`)
```bash
cd backend
cargo build --release --bin podmesh-installerd --bin podmesh-installer-cli
sudo ./target/release/podmesh-installerd --socket /run/podmesh/installer.sock
# Listens on /run/podmesh/installer.sock (0700 dir, 0600 socket, SO_PEERCRED UID check)
```

Query state and execute the two-step `plan` -> `apply(plan_hash)` flow over `/run/podmesh/installer.sock`:
```bash
printf '{"command":"GET_STATE"}\n' | sudo socat -t 30 - UNIX-CONNECT:/run/podmesh/installer.sock
PLAN_JSON=$(printf '{"command":"plan","config":{"disks":["/dev/vdb"],"raid_profile":"SINGLE","hostname":"podmesh-node-01","cluster_role":"AUTONOMOUS"}}\n' | sudo socat -t 30 - UNIX-CONNECT:/run/podmesh/installer.sock)
PLAN_HASH=$(echo "$PLAN_JSON" | jq -r '.plan_hash')
printf '{"command":"apply","plan_hash":"%s","config":{"disks":["/dev/vdb"],"raid_profile":"SINGLE","hostname":"podmesh-node-01","cluster_role":"AUTONOMOUS"}}\n' "$PLAN_HASH" | sudo socat -t 30 - UNIX-CONNECT:/run/podmesh/installer.sock
```

### 2. Build and Run the Flutter Linux Wizard
```bash
cd podmesh_installer_ui
flutter pub get
flutter build linux --release
./build/linux/x64/release/bundle/podmesh_installer_ui
```

---

## Governance & Companion Repository

- **Canonical Governance**: See [`INTENT.md`](INTENT.md), [`LAW.md`](LAW.md), [`LINEAGE.md`](LINEAGE.md), and [`AGENTS.md`](AGENTS.md).
- **Private Qualification Lab**: `xavdp-pro/podmesh-installer-lab`
- **License**: GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`) (see [`LICENSE`](LICENSE) and [`DEDICATION.md`](DEDICATION.md)).

## Work with Xavier de Poorter

I design and build infrastructure, custom applications and SaaS products. If you’re starting a project or need help with an existing system, email me directly at [xavier@xavdp.pro](mailto:xavier@xavdp.pro). A few lines about what you want to build or improve are enough. [Explore my work](https://xavdp.pro/).

---

## Support

If you find this project useful and would like to support its development, you can buy me a coffee:

[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-support-FFDD00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/xavdp)
