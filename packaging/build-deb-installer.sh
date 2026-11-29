#!/usr/bin/env bash
# =============================================================================
# PodMesh Bare-Metal Installer Daemon v2.5.6 — Debian 13 (Trixie) Package Builder
# Packaging & Security Invariants:
#  - Enforces 0755 on ./ and OS directories
#  - Fails closed (exit 1) when compiled Pure Rust podmesh-installerd binary is
#    absent unless ALLOW_LEGACY_PYTHON=1 is explicitly set (preserving legacy
#    Python scripts in /usr/share/podmesh-installer/ per non-deletion policy)
#  - Debian 13 usrmerge systemd unit (/usr/lib/systemd/system/podmesh-installerd.service)
#  - Secure AF_UNIX JSON IPC (/run/podmesh/installer.sock, 0700 dir, 0600 socket, SO_PEERCRED uid==0)
#  - Reproducible SHA-256 build via SOURCE_DATE_EPOCH
# =============================================================================
set -euo pipefail
umask 0022
export PATH="/root/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

PKG_NAME="podmesh-installer"
PKG_VERSION="2.5.6"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
RUST_BIN="${PODMESH_INSTALLERD_BIN:-${ROOT_DIR}/backend/target/release/podmesh-installerd}"
if [ -x "${RUST_BIN}" ]; then
    PKG_ARCH="${PKG_ARCH:-amd64}"
    SHIP_RUST_DAEMON=1
elif [ "${ALLOW_LEGACY_PYTHON:-0}" = "1" ]; then
    echo "WARNING [Installer]: Rust podmesh-installerd binary absent at ${RUST_BIN}; falling back to legacy Python daemon (ALLOW_LEGACY_PYTHON=1)" >&2
    PKG_ARCH="${PKG_ARCH:-all}"
    SHIP_RUST_DAEMON=0
else
    echo "FATAL [Fail-Closed]: Compiled Pure Rust podmesh-installerd binary not found or not executable at '${RUST_BIN}'." >&2
    echo "Compile backend/ first (cargo build --release --manifest-path backend/Cargo.toml) or set ALLOW_LEGACY_PYTHON=1 explicitly." >&2
    exit 1
fi

BUILD_DIR="$(mktemp -d /tmp/build-${PKG_NAME}.XXXXXX)"
DIST_DIR="${ROOT_DIR}/dist"

echo "=== [Installer] Packaging Debian 13 (Trixie): ${PKG_NAME}_${PKG_VERSION}_${PKG_ARCH}.deb (rust_daemon=${SHIP_RUST_DAEMON}) ==="

trap 'rm -rf "${BUILD_DIR}"' EXIT

chmod 0755 "${BUILD_DIR}"
mkdir -p -m 0755 "${BUILD_DIR}/DEBIAN"
mkdir -p -m 0755 "${BUILD_DIR}/usr" "${BUILD_DIR}/usr/bin" "${BUILD_DIR}/usr/sbin" "${BUILD_DIR}/usr/local" "${BUILD_DIR}/usr/local/sbin" "${BUILD_DIR}/usr/share" \
  "${BUILD_DIR}/usr/share/podmesh-installer" "${BUILD_DIR}/usr/lib" \
  "${BUILD_DIR}/usr/lib/systemd" "${BUILD_DIR}/usr/lib/systemd/system"
mkdir -p "${DIST_DIR}"

install -m 0755 "${ROOT_DIR}/packaging/shaper-btrfs-generation-switch" "${BUILD_DIR}/usr/local/sbin/shaper-btrfs-generation-switch"
install -m 0644 "${ROOT_DIR}/packaging/shaper-generation-recover.service" "${BUILD_DIR}/usr/lib/systemd/system/shaper-generation-recover.service"
install -m 0755 "${ROOT_DIR}/backend/podmesh_installerd.py" "${BUILD_DIR}/usr/share/podmesh-installer/podmesh_installerd.py"
install -m 0755 "${ROOT_DIR}/backend/meshfs_p2p_engine.py" "${BUILD_DIR}/usr/share/podmesh-installer/meshfs_p2p_engine.py"
install -m 0755 "${ROOT_DIR}/backend/meshfs_pool_orchestrator.py" "${BUILD_DIR}/usr/share/podmesh-installer/meshfs_pool_orchestrator.py"

RUST_CLI_BIN="${PODMESH_INSTALLER_CLI_BIN:-${ROOT_DIR}/backend/target/release/podmesh-installer-cli}"
if [ "${SHIP_RUST_DAEMON}" -eq 1 ]; then
    install -m 0755 "${RUST_BIN}" "${BUILD_DIR}/usr/sbin/podmesh-installerd"
    if [ -x "${RUST_CLI_BIN}" ]; then
        install -m 0755 "${RUST_CLI_BIN}" "${BUILD_DIR}/usr/bin/podmesh-installer-cli"
    fi
    EXEC_START="/usr/sbin/podmesh-installerd --socket /run/podmesh/installer.sock"
    DEPENDS_LIST="libc6, libc-bin, systemd, btrfs-progs, util-linux, fdisk, dosfstools, e2fsprogs, psmisc, coreutils, findutils, jq, openssl"
else
    install -m 0755 "${ROOT_DIR}/backend/podmesh_installerd.py" "${BUILD_DIR}/usr/sbin/podmesh-installerd"
    EXEC_START="/usr/bin/python3 /usr/sbin/podmesh-installerd"
    DEPENDS_LIST="python3, libc-bin, systemd, btrfs-progs, util-linux, fdisk, dosfstools, e2fsprogs, psmisc, coreutils, findutils, jq, openssl"
fi

cat << EOF > "${BUILD_DIR}/usr/lib/systemd/system/podmesh-installerd.service"
[Unit]
Description=PodMesh Bare-Metal Appliance Installer Daemon (Pure Rust AF_UNIX IPC v2.5.6)
After=local-fs.target

[Service]
Type=simple
User=root
Group=root
RuntimeDirectory=podmesh
RuntimeDirectoryMode=0700
UMask=0077
ExecStart=${EXEC_START}
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "${BUILD_DIR}/usr/lib/systemd/system/podmesh-installerd.service"

INSTALLED_SIZE="$(du -sk "${BUILD_DIR}" | awk '{print $1}')"

cat << EOF > "${BUILD_DIR}/DEBIAN/control"
Package: ${PKG_NAME}
Version: ${PKG_VERSION}
Section: admin
Priority: optional
Architecture: ${PKG_ARCH}
Installed-Size: ${INSTALLED_SIZE}
Depends: ${DEPENDS_LIST}
Recommends: squashfs-tools, grub-efi-amd64-signed, grub-pc-bin, shim-signed, wireguard-tools, sbsigntool, efibootmgr
Maintainer: Xavier DP <xavier@xavdp.pro>
Homepage: https://podmesh.xavdp.pro
Description: PodMesh Bare-Metal Appliance Installer Daemon (v2.5.6)
 Autonomous headless-capable Debian 13 (Trixie) bare-metal installer daemon
 controlled via hardened AF_UNIX JSON IPC (/run/podmesh/installer.sock, 0700 dir,
 0600 socket, kernel SO_PEERCRED uid==0, BLAKE3 two-step plan->apply guard).
 Provisions redundant GPT/EFI boot partitions, Btrfs RAID pools (@, @var, @meshfs,
 @root, @var_shaper, @mariadb_hot, @meshfs_cas, @pmbs_backups), and WireGuard mesh bootstrap.
EOF
chmod 0644 "${BUILD_DIR}/DEBIAN/control"

cat << 'EOF' > "${BUILD_DIR}/DEBIAN/postinst"
#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = "configure" ]; then
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl daemon-reload 2>/dev/null || true
        systemctl enable --now podmesh-installerd.service 2>/dev/null || true
    fi
fi
exit 0
EOF
chmod 0755 "${BUILD_DIR}/DEBIAN/postinst"

cat << 'EOF' > "${BUILD_DIR}/DEBIAN/prerm"
#!/usr/bin/env bash
set -e
if [ "${1:-}" = "remove" ]; then
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl stop podmesh-installerd.service 2>/dev/null || true
        systemctl disable podmesh-installerd.service 2>/dev/null || true
    fi
    rm -f /run/podmesh/installer.sock 2>/dev/null || true
fi
exit 0
EOF
chmod 0755 "${BUILD_DIR}/DEBIAN/prerm"

cat << 'EOF' > "${BUILD_DIR}/DEBIAN/postrm"
#!/usr/bin/env bash
set -e
if [ "${1:-}" = "remove" ] || [ "${1:-}" = "purge" ]; then
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl daemon-reload 2>/dev/null || true
    fi
fi
exit 0
EOF
chmod 0755 "${BUILD_DIR}/DEBIAN/postrm"

find "${BUILD_DIR}" -type d -exec chmod 0755 {} +

if git -C "${ROOT_DIR}" rev-parse HEAD >/dev/null 2>&1; then
    export SOURCE_DATE_EPOCH="$(git -C "${ROOT_DIR}" log -1 --format=%ct)"
else
    export SOURCE_DATE_EPOCH="1793100000"
fi
find "${BUILD_DIR}" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

DEB_OUT="${DIST_DIR}/${PKG_NAME}_${PKG_VERSION}_${PKG_ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "${BUILD_DIR}" "${DEB_OUT}"

ROOT_PERM="$(dpkg-deb -c "${DEB_OUT}" | awk '$6 == "./" {print $1}')"
if [ "${ROOT_PERM}" != "drwxr-xr-x" ]; then
    echo "FATAL [Invariant Breach]: ${DEB_OUT} root dir is ${ROOT_PERM}" >&2
    exit 1
fi

sha256sum "${DEB_OUT}" > "${DIST_DIR}/SHA256SUMS"
echo "[Installer] Debian 13 package built & verified: ${DEB_OUT}"
cat "${DIST_DIR}/SHA256SUMS"
