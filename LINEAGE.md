# Lineage — `podmesh-installer`

## Universal Multi-Platform Appliance & Installer Suite — v2.5.3 (2026-11-08)

- **Repository**: `xavdp-pro/podmesh-installer`
- **Current Version**: `v2.5.3`
- **Release Date**: `2026-11-08`
- **Formalization Origin**: Formalized from the initial Debian 13 bare-metal installer workstream under the **SHAPER PHOENIX** canonical structure.
- **Companion Laboratory Repository**: `xavdp-pro/podmesh-installer-lab` (private validation reports, Flutter/SPICE visual proofs, real loop-device block provisioning receipts, and Council Review synthesis for bare-metal installer architecture).

## Evolution Milestones

1. **Multi-Agent Council Architectural Synthesis (2026-10-25)**
   - Established the bare-metal appliance doctrine combining Debian 13 (Trixie, Linux 6.12), redundant GPT/EFI boot partitions, Btrfs RAID1/RAID0/RAID5/6 storage pools with dedicated `@root`, `@var_shaper`, `@meshfs_cas`, and `@pmbs_backups` subvolumes, and zero-open-port WireGuard bootstrap (`GEM-001`).
2. **Flutter Linux GUI + IPC Daemon + QEMU/SPICE Harness (2026-10-25 — 2026-10-27)**
   - Implemented `backend/podmesh_installerd.py` (`AF_UNIX` JSON daemon), `podmesh_installer_ui/` (4-step Flutter Linux native desktop wizard), `qemu-spice-test/qemu_spice_harness.py` (dual-disk 20 GiB VirtIO QEMU/SPICE/QMP testbench), and MeshFS P2P 4 MiB CAS replication engines (`backend/meshfs_p2p_engine.py`, `backend/meshfs_pool_orchestrator.py`).
3. **SHAPER PHOENIX Canonical Release (`v2.4.1`, 2026-10-28)**
   - Packaged into `xavdp-pro/podmesh-installer` (`v2.4.1`) with strict `.gitignore` hygiene (excluding `.qcow2`, `.iso`, `build/`, `.dart_tool/`) and paired with `xavdp-pro/podmesh-installer-lab`, adding multi-storage/multi-platform support (Proxmox VE, TrueNAS, Synology, Windows, Podman) and FastCDC / BLAKE3 atomic chunk reception.
4. **Pure Safe-Rust Installer Daemon & CLI Qualification (`v2.5.3`, 2026-11-08)**
   - Completed `#![forbid(unsafe_code)]` Rust workspace (`crates/podmesh-installerd`, `crates/podmesh-installer-cli`) with `SO_PEERCRED` caller authentication, strict block-device safety validation (`validate_target_disks` rejecting system mounts and path traversal), real `sgdisk` / `mkfs.vfat` / `mkfs.btrfs` / `@root` + `@var_shaper` + `@meshfs_cas` + `@pmbs_backups` subvolume provisioning, and `v2.5.3` version unification across the PodMesh suite.
