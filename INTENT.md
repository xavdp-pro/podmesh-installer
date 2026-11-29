# PodMesh Bare-Metal Appliance Installer (`podmesh-installer`) — Intent

Status: Canonical Design Intent, v2.5.3 (2026-11-08).
Owner: Xavier de Poorter. Prepared under the SHAPER PHOENIX canonical structure.

## Purpose

`podmesh-installer` is the autonomous Bare-Metal Debian 13 ("Trixie") Appliance Installer for PodMesh and SHAPER OS sovereign hosts (`v2.5.3`). It provides:

1. **A 100% Safe Rust Backend Daemon & CLI (`backend/src/lib.rs`, `podmesh-installerd`, `podmesh-installer-cli`)**: Compiled under `#![forbid(unsafe_code)]`, exposing a newline-delimited JSON IPC control plane over `/run/podmesh/installer.sock` (`0700` dir, `0600` socket) authenticated by kernel `SO_PEERCRED` (`uid == 0`). It enforces a two-step `PLAN -> APPLY(plan_hash)` BLAKE3 destructive guard, 3-partition GPT provisioning (`PODMESH-EFI`, `PODMESH-BOOT`, `PODMESH-BTRFS`), Authenticode-signed x86_64 UEFI PE/COFF bootloader installation (`BOOTX64.EFI` + `grubx64.efi`), and creation of all 8 canonical Btrfs subvolumes (`@`, `@var`, `@meshfs`, `@root`, `@var_shaper`, `@mariadb_hot` with `nodatacow`, `@meshfs_cas`, `@pmbs_backups`).
2. **Crash-Recoverable Transactional Btrfs Generation Switching (`packaging/shaper-btrfs-generation-switch` & `packaging/shaper-generation-recover.service`)**: Governs atomic `RENAME_EXCHANGE` (`mv -T --exchange`) promotion and rollback across the 3 recovery-set subvolumes (`@root`, `@var_shaper`, `@mariadb_hot`) with persistent `target_rootid` verification.
3. **A Native Flutter Linux Graphical Wizard (`podmesh_installer_ui/`)**: Provides an optional 4-step dark-mode appliance setup interface consuming the exact same JSON state machine (`GET_STATE`, `SCAN_DISKS`, `PLAN`, `APPLY`).

## Architectural Objectives

- **Turnkey Sovereign Appliance Provisioning**: Transform verified unmounted NVMe/SATA/SAS/loop block devices into hardened Debian 13 PodMesh nodes in a single deterministic pass.
- **Zero Public Attack Surface (`GEM-001`)**: Deploy the base operating system with zero public WAN listening TCP ports; local IPC uses `SO_PEERCRED`-verified `AF_UNIX` sockets under `/run/podmesh/installer.sock` and `/run/shaper`.
