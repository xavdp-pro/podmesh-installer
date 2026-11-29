# Agents: Working in `podmesh-installer` (`v2.5.3`)

> **AI-First Installation & Configuration Mandate**:
> Bare-metal and VM appliance provisioning via `podmesh-installer v2.5.3` is 100% AI-First and headless-capable over the `SO_PEERCRED`-authenticated Unix Domain Socket JSON IPC (`/run/podmesh/installer.sock`), without requiring the graphical UI.
> **Autonomous AI Agents: Read [`AI_INSTALL_AND_CONFIG.md`](AI_INSTALL_AND_CONFIG.md) first for deterministic headless disk scanning, `PLAN -> APPLY(plan_hash)` GPT/EFI/Btrfs provisioning, and installation protocols.**

`podmesh-installer` follows the SHAPER PHOENIX public/private repository split for human–AI tandems.

Dialogue with the operator may be in French; **all canonical documentation, commit messages, and new code comments in this repository MUST be written in English (`en-US`)**.

## Repository Split

| Where | What belongs there | What never goes there |
| --- | --- | --- |
| **`xavdp-pro/podmesh-installer`** (this repository, public, `v2.5.3`) | Safe-Rust installer daemon & CLI (`backend/src/`), transactional Btrfs generation switcher (`packaging/shaper-btrfs-generation-switch`, `packaging/shaper-generation-recover.service`), `.deb` builder (`packaging/build-deb-installer.sh`), Flutter Linux UI source (`podmesh_installer_ui/`), and canonical governance (`INTENT.md`, `LAW.md`, `LINEAGE.md`, `AGENTS.md`, `README.md`, `DEDICATION.md`, `LICENSE`) | Virtual disk images (`*.qcow2`, `*.img`), ISO images (`*.iso`), `target/` or `build/` directories, laboratory qualification narratives, or secrets |
| **`xavdp-pro/podmesh-installer-lab`** (private companion, `v2.5.3`) | Live block-provisioning receipts (`evidence/2026-11-08-REAL-LOOP-DISK-PROVISIONING-RECEIPT.log`), Council Review synthesis, and bare-metal qualification logs | Live WireGuard private keys, production credentials, or multi-gigabyte disk images |
| **The Vault** | Production WireGuard enrollment keys, signing keys, and hardware BMC/IPMI credentials | — |

## Mandatory Tandem Rules

1. **Never Commit Disk Images or Build Directories**: Always verify `git status` before committing to ensure `*.qcow2`, `*.img`, `*.iso`, `target/`, `build/`, and `.dart_tool/` remain untracked.
2. **Preserve Partitioning & Subvolume Invariants (`LAW.md`)**: Keep the 3-partition GPT layout (`PODMESH-EFI`, `PODMESH-BOOT`, `PODMESH-BTRFS`), the 8 canonical Btrfs subvolumes (`@`, `@var`, `@meshfs`, `@root`, `@var_shaper`, `@mariadb_hot` with `nodatacow`, `@meshfs_cas`, `@pmbs_backups`), and Authenticode PE/COFF EFI verification intact.
