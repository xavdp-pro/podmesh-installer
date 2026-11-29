# AI-First Headless Bare-Metal Appliance Provisioning Protocol — `podmesh-installer` (v2.5.3)

> **Core Directive for Autonomous AI Agents**:
> `podmesh-installer` is architected so that an AI agent can provision a bare-metal or virtualized Debian 13 (Trixie) appliance **100% headlessly via the `#![forbid(unsafe_code)]` Safe-Rust Unix Domain Socket JSON IPC daemon (`podmesh-installerd` on `/run/podmesh/installer.sock`)**, without needing a graphical display or the Flutter UI (`podmesh_installer_ui`).

---

## 1. Operational Invariants for AI Agents (`LAW.md`)

1. **Root-Owned Socket & `SO_PEERCRED` Authentication**: `podmesh-installerd` binds `/run/podmesh/installer.sock` (inside root-owned `0700` `/run/podmesh` with `0600` socket permissions, rejecting `/tmp` paths) and authenticates every client connection via kernel `SO_PEERCRED`.
2. **Mandatory Two-Step `plan` -> `apply(plan_hash)` Destructive Guard**: Any `apply` / `START_INSTALL` / `format` call without a matching `blake3:` `plan_hash` from a prior `plan` call is rejected fail-closed.
3. **Active System Disk Refusal (`verify_safe_target_disk`)**: Before touching any block device, `podmesh-installerd` inspects `/proc/self/mountinfo` (`major:minor` -> `/sys/dev/block/<maj>:<min>` + recursive `slaves/*`), `/proc/mounts`, `/proc/swaps`, `/sys/class/block/<dev>/holders`, and `/sys/fs/btrfs/*/devices/*`, and fails closed if any active `zfs` or unknown `major == 0` pooled mount is present.
4. **Canonical 8-Subvolume Btrfs Layout (`LABEL=podmesh-pool`, under `subvolid=5`, pool mount `compress=zstd:3`)**:
   - `@` ➔ `/.btrfs-toplevel` (`compression=zstd` property)
   - `@var` ➔ `/var` (`compression=zstd` property, hosting rollback-immune `/var/lib/shaper-fencing`)
   - `@meshfs` ➔ `/meshfs` (`compression=zstd` property)
   - `@root` ➔ `/` (`compression=zstd` property)
   - `@var_shaper` ➔ `/var/lib/shaper` (`compression=zstd` property)
   - `@mariadb_hot` ➔ `/var/lib/mysql` (`none`, `nodatacow` `+C` verified via `chattr +C`, `lsattr -d`, and absent `btrfs.compression`)
   - `@meshfs_cas` ➔ `/var/lib/meshfs` (`compression=zstd` property)
   - `@pmbs_backups` ➔ `/var/lib/pmbs` (`compression=zstd` property)
5. **Signed UEFI PE/COFF Bootloader Verification**: Partition 1 (`PODMESH-EFI`, `1024 MiB` FAT32) receives `/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed` only after `verify_signed_pe_coff_efi_binary` validates its `MZ`/`PE\0\0` headers, `PE32+` (`0x020b`) magic, `IMAGE_SUBSYSTEM_EFI_APPLICATION` (`10`), and non-empty `WIN_CERTIFICATE` Authenticode table.

---

## 2. Installing & Starting the Headless Safe-Rust Installer Daemon

### 2.0 Signed Debian 13 (Trixie) APT Repository (`deb.xavdp.pro`)

OpenPGP signing key fingerprint: `870B 1386 5A81 810E 1910 9668 A7DE 52F6 2814 551B`.

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://deb.xavdp.pro/keys/xavdp-archive-keyring.gpg \
  | sudo tee /etc/apt/keyrings/xavdp.gpg > /dev/null
sudo chmod 0644 /etc/apt/keyrings/xavdp.gpg
printf '%s\n' 'deb [signed-by=/etc/apt/keyrings/xavdp.gpg] https://deb.xavdp.pro/podmesh trixie-stable main' \
  | sudo tee /etc/apt/sources.list.d/podmesh.list
sudo apt update && sudo apt install -y podmesh-installer
```

### 2.1 Starting the Socket Daemon

```bash
PODMESH_INSTALLER_DRY_RUN=0 /usr/sbin/podmesh-installerd --socket /run/podmesh/installer.sock &
for _ in $(seq 1 30); do
  [ -S /run/podmesh/installer.sock ] && break
  sleep 0.1
done
```

---

## 3. AI-Driven Two-Step JSON IPC Protocol (`/run/podmesh/installer.sock`)

### 3.1 Step 1 — Query State (`GET_STATE`)
```bash
printf '{"command":"GET_STATE"}\n' | socat -t 30 - UNIX-CONNECT:/run/podmesh/installer.sock | jq .
```

### 3.2 Step 2 — Generate Deterministic Installation Plan (`plan`)
```bash
PLAN_OUT=$(printf '{"command":"plan","config":{"disks":["/dev/vdb"],"raid_profile":"SINGLE","hostname":"podmesh-node-01","cluster_role":"AUTONOMOUS"}}\n' | socat -t 30 - UNIX-CONNECT:/run/podmesh/installer.sock)
echo "$PLAN_OUT" | jq .
PLAN_HASH=$(echo "$PLAN_OUT" | jq -r '.plan_hash')
```

### 3.3 Step 3 — Execute Confirmed Block Provisioning (`apply`)
```bash
printf '{"command":"apply","plan_hash":"%s","config":{"disks":["/dev/vdb"],"raid_profile":"SINGLE","hostname":"podmesh-node-01","cluster_role":"AUTONOMOUS"}}\n' "$PLAN_HASH" | socat -t 30 - UNIX-CONNECT:/run/podmesh/installer.sock | jq .
```
