# PodMesh Bare-Metal Appliance Installer (`podmesh-installer`) — Invariant Law

Status: Binding Architectural Invariants, v2.5.3 (2026-11-08).
Scope: All backend daemon pipelines (`podmesh-installerd`), storage partitioning plans, transactional Btrfs generation switching (`shaper-btrfs-generation-switch`), and QEMU/KVM harnesses in `podmesh-installer`.

## Core Invariants

### LAW-1: Explicit Target Disk Verification & Two-Step `PLAN -> APPLY(plan_hash)` Guard
1. Block device discovery (`SCAN_DISKS`) MUST query hardware attributes (`NAME`, `SIZE`, `TYPE`, `MODEL`, `TRAN`, `ROTA`) via `lsblk -J -b` and restrict candidate targets strictly to whole block devices (`/dev/sd*`, `/dev/vd*`, `/dev/nvme*`, `/dev/loop*`) verified unmounted via `/proc/self/mountinfo` (`major:minor`), `/sys/dev/block/<maj>:<min>/slaves/*`, and `/sys/fs/btrfs/*/devices/*` (failing closed on `zfs` or unknown `major == 0` mounts).
2. Destructive partitioning and formatting phases (`APPLY` / `START_INSTALL` / `FORMAT_DISKS`) MUST NEVER execute automatically on daemon startup; they require an explicit two-step `PLAN -> APPLY(plan_hash)` sequence over `/run/podmesh/installer.sock` (`0700` dir, `0600` socket) authenticated by kernel `SO_PEERCRED` (`uid == 0`).

### LAW-2: 3-Partition GPT Layout, Signed PE/COFF EFI Bootloader & Mirror Redundancy
1. Every installation MUST provision a 3-partition GPT layout across each target disk: Partition 1 (`PODMESH-EFI`, 1024 MiB FAT32 `mkfs.vfat -F 32`), Partition 2 (`PODMESH-BOOT`, 2048 MiB `ext4`), and Partition 3 (`PODMESH-BTRFS`, `mkfs.btrfs -L podmesh-pool`).
2. The EFI System Partition MUST install only the Authenticode-signed x86_64 UEFI PE/COFF bootloader (`/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed`, verified for valid PE32+ headers and PKCS#7 `WIN_CERTIFICATE` Authenticode payload) to `/EFI/BOOT/BOOTX64.EFI` and `/EFI/podmesh/grubx64.efi` across all participating boot disks.

### LAW-3: Canonical 8-Subvolume Btrfs Pool Layout (`podmesh-pool`) & Rollback-Immune Fencing Floor
1. Every PodMesh appliance pool MUST create all 8 canonical sibling Btrfs subvolumes directly under top-level `subvolid=5`. On mainline Linux 6.12 (`fs/btrfs/props.c` `prop_compression_apply` and `fs/btrfs/inode.c` `inode_need_compress`), the filesystem-wide superblock mount option (`mount -o compress=zstd:3`) governs the active numeric `zstd` compression level (`3`) across the single-superblock pool, while per-subvolume `btrfs property set <subvol> compression zstd` pins `zstd` algorithm selection on the 7 compressed subvolumes (verified via `btrfs property get <subvol> compression` == `compression=zstd`), and `@mariadb_hot` enforces `FS_NOCOW_FL` (`chattr +C`, verified via `lsattr -d` `'C'` flag and absence of `btrfs.compression`), disabling both Copy-on-Write and Btrfs compression:

| Subvolume | Mountpoint | `btrfs.compression` Property | Pool Mount / Inode Options | Purpose |
| --- | --- | --- | --- | --- |
| `@` | `/.btrfs-toplevel` | `zstd` | `compress=zstd:3` | Dedicated operator staging subvolume |
| `@var` | `/var` | `zstd` | `compress=zstd:3` | System logs, package state, and rollback-immune `/var/lib/shaper-fencing` |
| `@meshfs` | `/meshfs` | `zstd` | `compress=zstd:3` | Mounted MeshFS namespace projection |
| `@root` | `/` | `zstd` | `compress=zstd:3` | Rollback-capable Debian 13 (Trixie) root filesystem (in transactional recovery set) |
| `@var_shaper` | `/var/lib/shaper` | `zstd` | `compress=zstd:3` | SHAPER Space state, Vault store, and Ramure ledger (in transactional recovery set) |
| `@mariadb_hot` | `/var/lib/mysql` | `none` (absent) | `nodatacow` (`+C`) | MariaDB hot transactional storage (in transactional recovery set) |
| `@meshfs_cas` | `/var/lib/meshfs` | `zstd` | `compress=zstd:3` | Content-Addressable Storage (4 MiB BLAKE3 chunks) |
| `@pmbs_backups` | `/var/lib/pmbs` | `zstd` | `compress=zstd:3` | High-density deduplicated PMBS backup manifests and encrypted chunks |

2. Transactional generation rollback (`shaper-btrfs-generation-switch --rollback`) exchanges `@root`, `@var_shaper`, and `@mariadb_hot` atomically via `RENAME_EXCHANGE` while keeping `@var` outside the reverted set. Before completing a rollback (and idempotently under `--recover` via `rollback_fencing_floor` in `shaper-generation-tx.json`), `shaper-btrfs-generation-switch` MUST advance `/var/lib/shaper-fencing/{fencing-floor.env,vault.epoch,broker.epoch}` on `@var` to `MAX_SEEN_EPOCH + 1`, preventing monotonic fencing epoch regression across snapshot rollbacks.

### LAW-4: Deterministic Qualification & Zero Image Bloat in Git
1. Any change to `podmesh-installerd` MUST be verified under `#![forbid(unsafe_code)]` unit tests and live loopback/KVM block provisioning before bare-metal promotion.
2. Ephemeral virtual disk images (`*.qcow2`, `*.raw`, `*.img`) and live ISO builds (`*.iso`) MUST NEVER be committed to Git.

### LAW-5: Zero Open Public TCP Ports (`GEM-001`)
1. The installed appliance rootfs MUST NOT expose unauthenticated TCP services on public interfaces.
2. Local IPC uses kernel `SO_PEERCRED`-verified `AF_UNIX` sockets under `/run/podmesh/installer.sock` and `/run/shaper`.
