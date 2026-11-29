#!/usr/bin/env bash
# ==============================================================================
# PodMesh & MeshFS v2.5.3 — Bootable Bare-Metal & VM Appliance Installer ISO
# ==============================================================================
# Builds a hybrid Legacy BIOS (i386-pc El Torito + MBR) + Microsoft-UEFI-CA
# Secure-Boot-signed UEFI (shimx64.efi.signed -> gcdx64.efi.signed) Debian 13
# ("Trixie") Live & Offline Appliance Installer ISO:
#   - Pre-bundles Linux 6.12, btrfs-progs, podman, openssh-server, qemu-guest-agent,
#     wireguard-tools, Authenticode-signed GRUB UEFI + shim, GRUB BIOS i386-pc,
#     and all 7 signed PodMesh v2.5.3 packages (podmesh, podmesh-cli, podmesh-meshfs,
#     podmesh-meshfs-s3, podmesh-backup-server, podmesh-pve-plugin, podmesh-installer).
#   - Supports:
#       1) Interactive Console Wizard (`podmesh-installer-cli tui` on tty1)
#       2) Headless AI Socket Mode (`/run/podmesh/installer.sock`, SO_PEERCRED uid==0)
#       3) Unattended Kernel-Cmdline Install (`podmesh.autoinstall=/dev/vda podmesh.sshkey_b64=...`)
# ==============================================================================
set -euo pipefail
umask 0022
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

VERSION="${VERSION:-2.5.6}"
DEBS_DIR=""
KEYRING_FILE=""
OUT_ISO=""
WORK_DIR=""
DEBIAN_MIRROR="${DEBIAN_MIRROR:-http://deb.debian.org/debian}"

usage() {
  cat >&2 <<USAGE
Usage: $0 --debs-dir <DIR> --out-iso <PATH.iso> [--keyring <xavdp-archive-keyring.gpg>] [--work-dir <DIR>]
USAGE
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --debs-dir) DEBS_DIR="$2"; shift 2 ;;
    --keyring) KEYRING_FILE="$2"; shift 2 ;;
    --out-iso) OUT_ISO="$2"; shift 2 ;;
    --work-dir) WORK_DIR="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "Unknown argument: $1" >&2; usage ;;
  esac
done

for tool in debootstrap mksquashfs xorriso grub-mkimage mkfs.vfat mmd mcopy sha256sum; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "FATAL: required host build tool '$tool' is not installed" >&2
    exit 1
  }
done

[[ -n "$DEBS_DIR" && -d "$DEBS_DIR" ]] || { echo "FATAL: --debs-dir directory missing" >&2; exit 1; }
[[ -n "$OUT_ISO" ]] || { echo "FATAL: --out-iso path required" >&2; exit 1; }

CREATED_TEMP_WORKDIR=0
if [[ -z "$WORK_DIR" ]]; then
  WORK_DIR="$(mktemp -d "/var/tmp/podmesh-iso-build-${VERSION}.XXXXXX")"
  CREATED_TEMP_WORKDIR=1
else
  if [[ -L "$WORK_DIR" ]]; then
    echo "FATAL: --work-dir '${WORK_DIR}' must not be a symlink" >&2
    exit 1
  fi
  case "$WORK_DIR" in
    ""|"/"|"/root"|"/home"|"/var"|"/var/tmp"|"/tmp"|"/usr"|"/etc")
      echo "FATAL: refusing unsafe top-level --work-dir '${WORK_DIR}'" >&2
      exit 1
      ;;
  esac
  mkdir -p "$WORK_DIR"
fi
chmod 0700 "$WORK_DIR"

ROOTFS="${WORK_DIR}/rootfs"
ISO_DIR="${WORK_DIR}/iso"

# Subshell function (`( set +e; ... )`) ensures `set -euo pipefail` in parent shell is NEVER disabled!
cleanup_mounts() (
  set +e
  sync
  for mp in "${ROOTFS}/dev/pts" "${ROOTFS}/dev" "${ROOTFS}/proc" "${ROOTFS}/sys" "${ROOTFS}/run"; do
    if mountpoint -q "$mp" 2>/dev/null; then
      umount "$mp" || umount -l "$mp" 2>/dev/null
    fi
  done
)

assert_no_active_mounts_under_workdir() {
  if awk -v pfx="${WORK_DIR}/" 'index($2, pfx) == 1 { found=1; print $2 } END { exit(found ? 0 : 1) }' /proc/mounts; then
    echo "FATAL: active mountpoints remain under ${WORK_DIR}; aborting to protect host filesystem" >&2
    exit 1
  fi
}

cleanup_on_exit() (
  set +e
  cleanup_mounts
  if [[ "$CREATED_TEMP_WORKDIR" -eq 1 ]]; then
    if ! awk -v pfx="${WORK_DIR}/" 'index($2, pfx) == 1 { found=1 } END { exit(found ? 0 : 1) }' /proc/mounts; then
      rm -rf "$WORK_DIR"
    fi
  fi
)
trap cleanup_on_exit EXIT

echo "=== [1/7] Preparing clean isolated build workspace at ${WORK_DIR} ==="
cleanup_mounts
assert_no_active_mounts_under_workdir
find "${WORK_DIR}" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
mkdir -p "${ROOTFS}" "${ISO_DIR}/live" "${ISO_DIR}/boot/grub" "${ISO_DIR}/.disk" "$(dirname "$OUT_ISO")"

echo "=== [2/7] Bootstrapping Debian 13 (Trixie) amd64 rootfs ==="
debootstrap --arch=amd64 --variant=minbase trixie "${ROOTFS}" "${DEBIAN_MIRROR}"

cat > "${ROOTFS}/etc/apt/sources.list" <<EOF
deb http://deb.debian.org/debian trixie main
deb http://deb.debian.org/debian-security trixie-security main
deb http://deb.debian.org/debian trixie-updates main
EOF

mount --bind /dev "${ROOTFS}/dev"
mount --bind /dev/pts "${ROOTFS}/dev/pts"
mount -t proc proc "${ROOTFS}/proc"
mount -t sysfs sysfs "${ROOTFS}/sys"

# Prevent services from starting inside the build chroot
cat > "${ROOTFS}/usr/sbin/policy-rc.d" <<'EOF'
#!/bin/sh
exit 101
EOF
chmod 0755 "${ROOTFS}/usr/sbin/policy-rc.d"

echo "=== [3/7] Installing Linux 6.12 kernel, Live-Boot, Btrfs, Podman & Signed Hybrid Bootloaders ==="
chroot "${ROOTFS}" /usr/bin/env DEBIAN_FRONTEND=noninteractive apt-get update
chroot "${ROOTFS}" /usr/bin/env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  linux-image-amd64 \
  live-boot \
  initramfs-tools \
  zstd \
  systemd \
  systemd-sysv \
  systemd-resolved \
  dbus \
  udev \
  kmod \
  locales \
  ca-certificates \
  curl \
  jq \
  openssl \
  socat \
  btrfs-progs \
  dosfstools \
  e2fsprogs \
  fdisk \
  util-linux \
  parted \
  squashfs-tools \
  grub-common \
  grub2-common \
  grub-pc-bin \
  grub-efi-amd64-bin \
  grub-efi-amd64-signed \
  shim-signed \
  efibootmgr \
  iproute2 \
  iputils-ping \
  nftables \
  wireguard-tools \
  openssh-server \
  qemu-guest-agent \
  podman \
  fuse3 \
  uidmap \
  slirp4netns \
  passt \
  less \
  procps \
  pciutils \
  kbd

echo "=== [4/7] Installing PodMesh & MeshFS v${VERSION} Debian 13 Fleet Packages ==="
mkdir -p "${ROOTFS}/tmp/podmesh-debs"
cp -p "${DEBS_DIR}"/*_${VERSION}_*.deb "${ROOTFS}/tmp/podmesh-debs/"
ls -lh "${ROOTFS}/tmp/podmesh-debs/"

chroot "${ROOTFS}" /usr/bin/env DEBIAN_FRONTEND=noninteractive bash -c '
  set -euo pipefail
  apt-get install -y --no-install-recommends /tmp/podmesh-debs/*.deb
  podmesh --version || true
  podmesh-ctl --version
  meshfs --help >/dev/null
  meshfs-s3 --help >/dev/null
  pmbs --help >/dev/null
  podmesh-installerd --version
  podmesh-installer-cli --version
'
rm -rf "${ROOTFS}/tmp/podmesh-debs"

# Pre-configure official signed APT repository deb.xavdp.pro for seamless post-install updates
mkdir -p -m 0755 "${ROOTFS}/etc/apt/keyrings" "${ROOTFS}/etc/apt/sources.list.d"
if [[ -n "$KEYRING_FILE" && -f "$KEYRING_FILE" ]]; then
  install -m 0644 "$KEYRING_FILE" "${ROOTFS}/etc/apt/keyrings/xavdp.gpg"
  cat > "${ROOTFS}/etc/apt/sources.list.d/podmesh.list" <<'EOF'
deb [signed-by=/etc/apt/keyrings/xavdp.gpg] https://deb.xavdp.pro/podmesh trixie-stable main
EOF
  chmod 0644 "${ROOTFS}/etc/apt/sources.list.d/podmesh.list"
fi

echo "=== [5/7] Wiring Live-ISO Installer Autostart, Rescue Shell, SSH Keygen & Hardware Drivers ==="
cat >> "${ROOTFS}/etc/initramfs-tools/modules" <<'EOF'
overlay
squashfs
loop
isofs
sr_mod
cdrom
btrfs
zstd_compress
virtio_pci
virtio_blk
virtio_scsi
virtio_net
hv_vmbus
hv_storvsc
hv_netvsc
hyperv_keyboard
hyperv_drm
nvme
ahci
sd_mod
usb_storage
uas
EOF

mkdir -p -m 0755 "${ROOTFS}/etc/systemd/network" "${ROOTFS}/etc/systemd/system/systemd-networkd-wait-online.service.d"
cat > "${ROOTFS}/etc/systemd/network/20-podmesh-wired.network" <<'EOF'
[Match]
Name=en* eth*

[Network]
DHCP=yes
IPv6AcceptRA=yes
EOF
chmod 0644 "${ROOTFS}/etc/systemd/network/20-podmesh-wired.network"

cat > "${ROOTFS}/etc/systemd/system/systemd-networkd-wait-online.service.d/timeout.conf" <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/lib/systemd/systemd-networkd-wait-online --any --timeout=10
EOF
chmod 0644 "${ROOTFS}/etc/systemd/system/systemd-networkd-wait-online.service.d/timeout.conf"

# First-boot SSH host key generation (needed in both Live Rescue and Installed OS)
cat > "${ROOTFS}/usr/lib/systemd/system/podmesh-ssh-keygen.service" <<'EOF'
[Unit]
Description=Generate Unique OpenSSH Host Keys on First Boot
Before=ssh.service sshd.service
ConditionPathExists=!/etc/ssh/ssh_host_ed25519_key

[Service]
Type=oneshot
ExecStart=/usr/bin/ssh-keygen -A
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "${ROOTFS}/usr/lib/systemd/system/podmesh-ssh-keygen.service"

cat > "${ROOTFS}/usr/local/sbin/podmesh-live-autostart" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail

log_both() {
  echo "$*" >/dev/console 2>/dev/null || echo "$*"
  if [[ -c /dev/ttyS0 ]]; then
    ( echo "$*" >/dev/ttyS0 ) 2>/dev/null || true
  fi
}

# Ensure podmesh-installerd is listening on /run/podmesh/installer.sock (non-dry-run)
systemctl start podmesh-installerd.service 2>/dev/null || true
for _ in $(seq 1 40); do
  [[ -S /run/podmesh/installer.sock ]] && break
  sleep 0.25
done

AUTO_DISK=""
AUTO_HOST="podmesh-node-01"
AUTO_RAID=""
AUTO_SSHKEY_B64=""
AUTO_PWHASH_FILE=""
AUTO_IP_CIDR=""
AUTO_GW=""
AUTO_DNS=""
AUTO_POWEROFF="0"
AUTO_REBOOT="0"

for tok in $(cat /proc/cmdline); do
  case "$tok" in
    podmesh.autoinstall=*)  AUTO_DISK="${tok#podmesh.autoinstall=}" ;;
    podmesh.hostname=*)     AUTO_HOST="${tok#podmesh.hostname=}" ;;
    podmesh.raid=*)         AUTO_RAID="${tok#podmesh.raid=}" ;;
    podmesh.sshkey_b64=*)   AUTO_SSHKEY_B64="${tok#podmesh.sshkey_b64=}" ;;
    podmesh.pwhash_file=*)  AUTO_PWHASH_FILE="${tok#podmesh.pwhash_file=}" ;;
    podmesh.ip=*)           AUTO_IP_CIDR="${tok#podmesh.ip=}" ;;
    podmesh.gw=*)           AUTO_GW="${tok#podmesh.gw=}" ;;
    podmesh.dns=*)          AUTO_DNS="${tok#podmesh.dns=}" ;;
    podmesh.poweroff=1)     AUTO_POWEROFF="1" ;;
    podmesh.reboot=1)       AUTO_REBOOT="1" ;;
  esac
done

if [[ -n "$AUTO_DISK" ]]; then
  log_both "======================================================================"
  log_both "  [PodMesh Live ISO] Starting Unattended Appliance Install -> ${AUTO_DISK}"
  log_both "======================================================================"
  CLI_ARGS=()
  IFS=',' read -ra DISK_LIST <<< "$AUTO_DISK"
  for d in "${DISK_LIST[@]}"; do
    [[ -n "$d" ]] && CLI_ARGS+=(--disk "$d")
  done
  CLI_ARGS+=(--hostname "$AUTO_HOST" --confirm-wipe)
  [[ -n "$AUTO_RAID" ]] && CLI_ARGS+=(--raid "$AUTO_RAID")
  [[ -n "$AUTO_IP_CIDR" ]] && CLI_ARGS+=(--ip-cidr "$AUTO_IP_CIDR")
  [[ -n "$AUTO_GW" ]] && CLI_ARGS+=(--gateway "$AUTO_GW")
  [[ -n "$AUTO_DNS" ]] && CLI_ARGS+=(--dns "$AUTO_DNS")

  if [[ -n "$AUTO_PWHASH_FILE" && -f "$AUTO_PWHASH_FILE" ]]; then
    CLI_ARGS+=(--password-hash-file "$AUTO_PWHASH_FILE")
  fi
  if [[ -n "$AUTO_SSHKEY_B64" ]]; then
    DEC_KEY="$(printf '%s' "$AUTO_SSHKEY_B64" | base64 -d)"
    CLI_ARGS+=(--ssh-key "$DEC_KEY")
  fi

  if [[ -z "$AUTO_SSHKEY_B64" && ( -z "$AUTO_PWHASH_FILE" || ! -f "$AUTO_PWHASH_FILE" ) ]]; then
    log_both "FATAL [Fail-Closed]: Unattended install refuses predictable default credentials."
    log_both "Supply podmesh.sshkey_b64=<base64-pubkey> (or podmesh.pwhash_file=<path>)."
    exec /bin/bash -l </dev/tty1 >/dev/tty1 2>&1
  fi

  OUT_LOG="/run/podmesh/autoinstall.log"
  if /usr/bin/podmesh-installer-cli auto-install "${CLI_ARGS[@]}" >"$OUT_LOG" 2>&1; then
    cat "$OUT_LOG" >/dev/console 2>/dev/null || true
    if [[ -c /dev/ttyS0 ]]; then ( cat "$OUT_LOG" >/dev/ttyS0 ) 2>/dev/null || true; fi
    log_both "======================================================================"
    log_both "  [PodMesh Live ISO] UNATTENDED INSTALL SUCCEEDED ON ${AUTO_DISK}"
    log_both "======================================================================"
    sync
    if [[ "$AUTO_POWEROFF" == "1" ]]; then
      sleep 1
      systemctl poweroff
      exit 0
    elif [[ "$AUTO_REBOOT" == "1" ]]; then
      sleep 1
      systemctl reboot
      exit 0
    fi
    exec /bin/bash -l </dev/tty1 >/dev/tty1 2>&1
  else
    cat "$OUT_LOG" >/dev/console 2>/dev/null || true
    if [[ -c /dev/ttyS0 ]]; then ( cat "$OUT_LOG" >/dev/ttyS0 ) 2>/dev/null || true; fi
    log_both "ERROR: Unattended installation failed on ${AUTO_DISK}; dropping to rescue shell on tty1."
    exec /bin/bash -l </dev/tty1 >/dev/tty1 2>&1
  fi
fi

# Interactive mode on tty1: launch the Safe-Rust TUI wizard, falling back to interactive root shell if exited
/usr/bin/podmesh-installer-cli tui </dev/tty1 >/dev/tty1 2>&1 || true
exec /bin/bash -l </dev/tty1 >/dev/tty1 2>&1
EOF
chmod 0755 "${ROOTFS}/usr/local/sbin/podmesh-live-autostart"

# Note: Do NOT put `multi-user.target` in `After=` (WantedBy=multi-user.target creates implicit Before=multi-user.target!)
cat > "${ROOTFS}/etc/systemd/system/podmesh-live-installer.service" <<'EOF'
[Unit]
Description=PodMesh & MeshFS Live ISO Appliance Installer Wizard
ConditionKernelCommandLine=podmesh.live=1
After=systemd-udevd.service podmesh-installerd.service
Wants=podmesh-installerd.service
Conflicts=getty@tty1.service

[Service]
Type=simple
StandardInput=tty
StandardOutput=tty
TTYPath=/dev/tty1
TTYReset=yes
TTYVHangup=yes
ExecStart=/usr/local/sbin/podmesh-live-autostart

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "${ROOTFS}/etc/systemd/system/podmesh-live-installer.service"

# Live Rescue Shell service when operator picks "Live Rescue Shell & AI Socket" (boot=live without podmesh.live=1)
cat > "${ROOTFS}/etc/systemd/system/podmesh-live-rescue.service" <<'EOF'
[Unit]
Description=PodMesh & MeshFS Live ISO Rescue Root Console on tty1
ConditionKernelCommandLine=boot=live
ConditionKernelCommandLine=!podmesh.live=1
After=systemd-udevd.service podmesh-installerd.service
Wants=podmesh-installerd.service
Conflicts=getty@tty1.service

[Service]
Type=simple
StandardInput=tty
StandardOutput=tty
TTYPath=/dev/tty1
TTYReset=yes
TTYVHangup=yes
ExecStart=/bin/bash -l
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "${ROOTFS}/etc/systemd/system/podmesh-live-rescue.service"

chroot "${ROOTFS}" systemctl enable \
  systemd-networkd.service \
  systemd-resolved.service \
  podmesh-ssh-keygen.service \
  ssh.service \
  qemu-guest-agent.service \
  podmesh-installerd.service \
  podmesh-live-installer.service \
  podmesh-live-rescue.service

chroot "${ROOTFS}" update-initramfs -u -k all

# Verify signed UEFI binaries exist inside ROOTFS before closing chroot
for req_efi in \
  "${ROOTFS}/usr/lib/shim/shimx64.efi.signed" \
  "${ROOTFS}/usr/lib/grub/x86_64-efi-signed/gcdx64.efi.signed" \
  "${ROOTFS}/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed" \
  "${ROOTFS}/usr/lib/grub/i386-pc/boot_hybrid.img"; do
  [[ -f "$req_efi" ]] || { echo "FATAL: missing required bootloader binary ${req_efi}" >&2; exit 1; }
done

# Clean chroot policy-rc.d, APT caches, SSH host keys, resolv.conf, and machine-id before SquashFS packing
rm -f "${ROOTFS}/usr/sbin/policy-rc.d"
rm -f "${ROOTFS}/etc/ssh/ssh_host_"*
rm -f "${ROOTFS}/etc/resolv.conf"
ln -s ../run/systemd/resolve/stub-resolv.conf "${ROOTFS}/etc/resolv.conf"
: > "${ROOTFS}/etc/machine-id"
chmod 0644 "${ROOTFS}/etc/machine-id"
chroot "${ROOTFS}" apt-get clean
rm -rf "${ROOTFS}/var/lib/apt/lists/"* "${ROOTFS}/tmp/"* "${ROOTFS}/var/tmp/"*

KVER="$(ls -1 "${ROOTFS}/boot/" | sed -n 's/^vmlinuz-//p' | sort -V | tail -n 1)"
[[ -n "$KVER" ]] || { echo "FATAL: kernel image missing in ${ROOTFS}/boot" >&2; exit 1; }
cp -p "${ROOTFS}/boot/vmlinuz-${KVER}" "${ISO_DIR}/live/vmlinuz"
cp -p "${ROOTFS}/boot/initrd.img-${KVER}" "${ISO_DIR}/live/initrd.img"

# Copy signed UEFI & BIOS GRUB assets to ISO staging BEFORE unmounting/compressing
mkdir -p "${ISO_DIR}/EFI/BOOT" "${ISO_DIR}/EFI/debian"
cp -p "${ROOTFS}/usr/lib/shim/shimx64.efi.signed" "${ISO_DIR}/EFI/BOOT/BOOTX64.EFI"
cp -p "${ROOTFS}/usr/lib/grub/x86_64-efi-signed/gcdx64.efi.signed" "${ISO_DIR}/EFI/BOOT/grubx64.efi"
cp -p "${ROOTFS}/usr/lib/grub/x86_64-efi-signed/gcdx64.efi.signed" "${ISO_DIR}/EFI/debian/grubx64.efi"
if [[ -f "${ROOTFS}/usr/lib/shim/mmx64.efi.signed" ]]; then
  cp -p "${ROOTFS}/usr/lib/shim/mmx64.efi.signed" "${ISO_DIR}/EFI/BOOT/mmx64.efi"
  cp -p "${ROOTFS}/usr/lib/shim/mmx64.efi.signed" "${ISO_DIR}/EFI/debian/mmx64.efi"
fi
cp -a "${ROOTFS}/usr/lib/grub/i386-pc" "${ISO_DIR}/boot/grub/"
cp -p "${ROOTFS}/usr/lib/grub/i386-pc/boot_hybrid.img" "${WORK_DIR}/boot_hybrid.img"

cleanup_mounts
assert_no_active_mounts_under_workdir

echo "=== [6/7] Compressing Debian 13 + PodMesh v${VERSION} SquashFS ==="
mksquashfs "${ROOTFS}" "${ISO_DIR}/live/filesystem.squashfs" -comp zstd -Xcompression-level 6 -noappend
(cd "${ISO_DIR}/live" && sha256sum vmlinuz initrd.img filesystem.squashfs > SHA256SUMS)

printf 'PodMesh & MeshFS Sovereign Appliance %s (Debian 13 Trixie amd64)\n' "${VERSION}" > "${ISO_DIR}/.disk/info"
cp -p "${ISO_DIR}/.disk/info" "${ISO_DIR}/.disk/mini-info"

cat > "${ISO_DIR}/boot/grub/grub.cfg" <<EOF
if serial --unit=0 --speed=115200; then
    terminal_input --append serial
    terminal_output --append serial
fi
set timeout=5
set default=0

menuentry "Install PodMesh & MeshFS v${VERSION} Sovereign Appliance (Interactive Console Wizard)" {
    linux /live/vmlinuz boot=live components podmesh.live=1 console=ttyS0,115200n8 console=tty0
    initrd /live/initrd.img
}

menuentry "PodMesh & MeshFS v${VERSION} — Live Rescue Shell & AI Socket (/run/podmesh/installer.sock)" {
    linux /live/vmlinuz boot=live components console=ttyS0,115200n8 console=tty0
    initrd /live/initrd.img
}
EOF

cat > "${ISO_DIR}/EFI/debian/grub.cfg" <<'EOF'
search --no-floppy --file --set=root /.disk/info
set prefix=($root)/boot/grub
configfile $prefix/grub.cfg
EOF
cp -p "${ISO_DIR}/EFI/debian/grub.cfg" "${ISO_DIR}/EFI/BOOT/grub.cfg"

echo "=== [7/7] Assembling Signed UEFI Secure Boot + Legacy BIOS Hybrid ISO (${OUT_ISO}) ==="
grub-mkimage -O i386-pc-eltorito \
  -d "${ISO_DIR}/boot/grub/i386-pc" \
  -p /boot/grub \
  -o "${ISO_DIR}/boot/grub/eltorito.img" \
  biosdisk iso9660 part_gpt part_msdos normal boot linux configfile search search_fs_file search_fs_uuid search_label ls cat echo gzio terminal serial

EFI_IMG="${ISO_DIR}/boot/grub/efi.img"
truncate -s 16M "${EFI_IMG}"
mkfs.vfat -F 16 -n PODMESH_ISO "${EFI_IMG}" >/dev/null
mmd -i "${EFI_IMG}" ::/EFI ::/EFI/BOOT ::/EFI/debian
mcopy -i "${EFI_IMG}" "${ISO_DIR}/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "${EFI_IMG}" "${ISO_DIR}/EFI/BOOT/grubx64.efi" ::/EFI/BOOT/grubx64.efi
mcopy -i "${EFI_IMG}" "${ISO_DIR}/EFI/debian/grubx64.efi" ::/EFI/debian/grubx64.efi
if [[ -f "${ISO_DIR}/EFI/BOOT/mmx64.efi" ]]; then
  mcopy -i "${EFI_IMG}" "${ISO_DIR}/EFI/BOOT/mmx64.efi" ::/EFI/BOOT/mmx64.efi
  mcopy -i "${EFI_IMG}" "${ISO_DIR}/EFI/debian/mmx64.efi" ::/EFI/debian/mmx64.efi
fi
mcopy -i "${EFI_IMG}" "${ISO_DIR}/EFI/debian/grub.cfg" ::/EFI/debian/grub.cfg
mcopy -i "${EFI_IMG}" "${ISO_DIR}/EFI/BOOT/grub.cfg" ::/EFI/BOOT/grub.cfg

xorriso -as mkisofs \
  -r -V "PODMESH_253_INSTALL" -J -joliet-long \
  -b boot/grub/eltorito.img \
    -no-emul-boot -boot-load-size 4 -boot-info-table --grub2-boot-info \
  --grub2-mbr "${WORK_DIR}/boot_hybrid.img" \
  -eltorito-alt-boot \
  -e boot/grub/efi.img \
    -no-emul-boot -isohybrid-gpt-basdat \
  -o "${OUT_ISO}" \
  "${ISO_DIR}"

sha256sum "${OUT_ISO}" > "${OUT_ISO}.sha256"

echo "=== ISO BUILD COMPLETE ==="
ls -lh "${OUT_ISO}" "${OUT_ISO}.sha256"
cat "${OUT_ISO}.sha256"
