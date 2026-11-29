#![forbid(unsafe_code)]
//! PodMesh Bare-Metal Installer Daemon (`podmesh-installerd`) — v2.5.3
//!
//! Enforces PodMesh v2.5.3 security invariants (100% safe Rust, `#![forbid(unsafe_code)]`):
//! 1. Secure Socket Path (`/run/podmesh/installer.sock`) in a `0700` directory with
//!    socket mode `0600`, strictly rejecting `/tmp` or `/var/tmp` paths vulnerable
//!    to symlink and socket squatting.
//! 2. Kernel `SO_PEERCRED` (`uid == 0`) Enforcement: every accepted UNIX domain
//!    socket connection is inspected via safe `rustix::net::sockopt::socket_peercred`
//!    (`getsockopt(SOL_SOCKET, SO_PEERCRED)`) before processing any command,
//!    rejecting non-root peer UIDs immediately.
//! 3. Two-Step `plan -> apply(plan_hash)` Destructive Guard: destructive disk
//!    operations (`install`, `format`, `START_INSTALL`, `FORMAT_DISKS`) must provide
//!    the deterministic BLAKE3 `plan_hash` returned by `plan`, rejecting any
//!    unconfirmed or mutated destructive request.
//! 4. Real Non-`--dry-run` Block Provisioning: when `dry_run: false` (`execute_block_io: true`),
//!    verifies that target block devices (`/dev/sd*`, `/dev/vd*`, `/dev/xvd*`, `/dev/nvme*`, `/dev/loop*`)
//!    have no mounted partitions or active device-mapper holders, partitions them with
//!    a 3-partition GPT layout (`sfdisk`), formats Partition 3 as `btrfs` (`mkfs.btrfs`),
//!    and creates the canonical PodMesh Btrfs subvolumes (`@`, `@var`, `@meshfs`, `@root`,
//!    `@var_shaper`, `@mariadb_hot`, `@meshfs_cas`, `@pmbs_backups`).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

pub const VERSION: &str = "2.5.6";
pub const DEFAULT_SOCKET_DIR: &str = "/run/podmesh";
pub const DEFAULT_SOCKET_PATH: &str = "/run/podmesh/installer.sock";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubvolumeSpec {
    pub name: String,
    pub mount: String,
    pub compression: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub options: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstallPlanRequest {
    pub disks: Vec<String>,
    pub raid_profile: String,
    #[serde(default = "default_hostname")]
    pub hostname: String,
    #[serde(default = "default_cluster_role")]
    pub cluster_role: String,
    #[serde(default)]
    pub install_os: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_squashfs: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_password_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_authorized_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_cidr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<String>,
}

impl Default for InstallPlanRequest {
    fn default() -> Self {
        Self {
            disks: Vec::new(),
            raid_profile: "SINGLE".to_string(),
            hostname: default_hostname(),
            cluster_role: default_cluster_role(),
            install_os: false,
            rootfs_squashfs: None,
            root_password_hash: None,
            ssh_authorized_key: None,
            ip_cidr: None,
            gateway: None,
            dns: None,
        }
    }
}

fn default_hostname() -> String {
    "podmesh-node-01".to_string()
}

fn default_cluster_role() -> String {
    "AUTONOMOUS".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstallPlan {
    pub disks: Vec<String>,
    pub raid_profile: String,
    pub hostname: String,
    pub cluster_role: String,
    pub efi_size_mb: u32,
    pub boot_size_mb: u32,
    pub subvolumes: Vec<SubvolumeSpec>,
    pub plan_hash: String,
    #[serde(default)]
    pub install_os: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_squashfs: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_password_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_authorized_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_cidr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<String>,
}

/// Validates that a socket path is never located in world-writable `/tmp` or `/var/tmp`
/// and contains no parent-directory traversal.
pub fn validate_socket_path(socket_path: &Path) -> io::Result<()> {
    if !socket_path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "installer socket path must be absolute",
        ));
    }
    if socket_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "installer socket path must not contain '..'",
        ));
    }
    for forbidden_prefix in [Path::new("/tmp"), Path::new("/var/tmp")] {
        if socket_path.starts_with(forbidden_prefix) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "insecure socket path in /tmp or /var/tmp is forbidden (symlink/socket squatting risk); use /run/podmesh/installer.sock",
            ));
        }
    }
    let valid_filename = socket_path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|name| {
            name == "installer.sock"
                || (name.starts_with("installer-")
                    && name.ends_with(".sock")
                    && name.len() > "installer-.sock".len())
        })
        .unwrap_or(false);
    if !valid_filename {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket filename must be installer.sock (or installer-<suffix>.sock)",
        ));
    }
    Ok(())
}

/// Creates or verifies the parent socket directory with strict `0700` permissions
/// and refuses symlinks.
pub fn ensure_secure_socket_dir(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "socket directory is a symlink or not a directory",
                ));
            }
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            let meta = fs::symlink_metadata(dir)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "socket directory is a symlink or not a directory",
                ));
            }
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        Err(e) => return Err(e),
    }
    Ok(())
}

/// Binds the installer Unix Domain Socket inside a `0700` directory with socket mode `0600`.
pub fn bind_secure_socket(socket_path: &Path) -> io::Result<UnixListener> {
    validate_socket_path(socket_path)?;
    let parent = socket_path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "socket path missing parent directory")
    })?;
    ensure_secure_socket_dir(parent)?;

    if let Ok(meta) = fs::symlink_metadata(socket_path) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to unlink symlink at socket path",
            ));
        }
        fs::remove_file(socket_path)?;
    }

    let listener = UnixListener::bind(socket_path)?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Validates RFC 1123 single-label hostname (`1..=63` ASCII `[a-zA-Z0-9-]`, not starting/ending with `-`).
pub fn validate_hostname(hostname: &str) -> Result<(), String> {
    if hostname.is_empty() || hostname.len() > 63 {
        return Err("hostname must be 1..=63 ASCII characters".into());
    }
    if hostname.starts_with('-') || hostname.ends_with('-') {
        return Err("hostname must not start or end with '-'".into());
    }
    if !hostname
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(format!(
            "hostname '{hostname}' contains forbidden characters (expected [a-zA-Z0-9-])"
        ));
    }
    Ok(())
}

/// Validates an optional SquashFS rootfs image path, strictly forbidding parent traversal (`..`)
/// and untrusted world-writable `/tmp` or `/var/tmp` directories.
pub fn validate_rootfs_squashfs_path(raw: &str) -> Result<(), String> {
    let p = Path::new(raw);
    if !p.is_absolute() {
        return Err("rootfs_squashfs path must be absolute".into());
    }
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("rootfs_squashfs path must not contain '..'".into());
    }
    for forbidden in [Path::new("/tmp"), Path::new("/var/tmp")] {
        if p.starts_with(forbidden) {
            return Err("rootfs_squashfs in /tmp or /var/tmp is forbidden".into());
        }
    }
    if !raw.ends_with(".squashfs") {
        return Err("rootfs_squashfs path must end with .squashfs".into());
    }
    Ok(())
}

/// Validates optional `crypt(3)` password hash (`$6$...` or `$y$...`) against `/etc/shadow` field injection.
pub fn validate_password_hash(hash: &str) -> Result<(), String> {
    if hash.is_empty() || hash.len() > 256 {
        return Err("root_password_hash must be 1..=256 characters".into());
    }
    if hash.contains(':') || hash.contains('\n') || hash.contains('\r') || hash.contains('\0') {
        return Err("root_password_hash contains forbidden delimiter characters".into());
    }
    if !(hash.starts_with("$6$") || hash.starts_with("$y$") || hash.starts_with("$5$")) {
        return Err("root_password_hash must be a crypt(3) hash starting with $6$ or $y$".into());
    }
    Ok(())
}

/// Validates an optional single-line OpenSSH public key (`ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-*`).
pub fn validate_ssh_public_key(key: &str) -> Result<(), String> {
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 {
        return Err("ssh_authorized_key must be 1..=4096 characters".into());
    }
    if trimmed.contains('\n') || trimmed.contains('\r') || trimmed.contains('\0') {
        return Err("ssh_authorized_key must be a single line".into());
    }
    let valid_prefix = ["ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-"];
    if !valid_prefix.iter().any(|p| trimmed.starts_with(p)) {
        return Err("ssh_authorized_key must start with ssh-ed25519, ssh-rsa, or ecdsa-sha2-*".into());
    }
    Ok(())
}

/// Validates an IPv4 address (`a.b.c.d`).
pub fn validate_ipv4_addr(raw: &str) -> Result<(), String> {
    let addr: std::net::Ipv4Addr = raw
        .parse()
        .map_err(|_| format!("invalid IPv4 address '{raw}'"))?;
    if addr.is_unspecified() {
        return Err("unspecified 0.0.0.0 IPv4 address is forbidden".into());
    }
    Ok(())
}

/// Validates an IPv4 CIDR address (`a.b.c.d/prefix`, `1..=32`).
pub fn validate_ipv4_cidr(raw: &str) -> Result<(), String> {
    let Some((ip_part, prefix_part)) = raw.split_once('/') else {
        return Err(format!("ip_cidr '{raw}' must be in a.b.c.d/prefix format"));
    };
    validate_ipv4_addr(ip_part)?;
    let prefix: u8 = prefix_part
        .parse()
        .map_err(|_| format!("invalid CIDR prefix in '{raw}'"))?;
    if !(1..=32).contains(&prefix) {
        return Err(format!("CIDR prefix in '{raw}' must be 1..=32"));
    }
    Ok(())
}

/// Enforces exact minimum/maximum deduplicated disk cardinality for each Btrfs RAID profile
/// so `RAID1`/`RAID0`/`RAID5`/`RAID6`/`RAID10` can never be planned or provisioned on fewer disks
/// and `SINGLE` cannot silently accept multi-disk inputs.
pub fn validate_raid_profile_disk_cardinality(
    raid_profile: &str,
    deduped_disk_count: usize,
) -> Result<(), String> {
    match raid_profile {
        "SINGLE" => {
            if deduped_disk_count != 1 {
                return Err(format!(
                    "SINGLE profile requires exactly 1 target disk, got {deduped_disk_count}"
                ));
            }
        }
        "RAID0" | "RAID1" => {
            if deduped_disk_count < 2 {
                return Err(format!(
                    "{raid_profile} profile requires at least 2 distinct target disks, got {deduped_disk_count}"
                ));
            }
        }
        "RAID5" => {
            if deduped_disk_count < 3 {
                return Err(format!(
                    "RAID5 profile requires at least 3 distinct target disks, got {deduped_disk_count}"
                ));
            }
        }
        "RAID6" | "RAID10" => {
            if deduped_disk_count < 4 {
                return Err(format!(
                    "{raid_profile} profile requires at least 4 distinct target disks, got {deduped_disk_count}"
                ));
            }
        }
        other => return Err(format!("unsupported RAID profile: {other}")),
    }
    Ok(())
}

/// Validates syntactic block device allowlist (`/dev/sd[a-z]+`, `/dev/vd[a-z]+`,
/// `/dev/xvd[a-z]+`, `/dev/nvme<N>n<M>`, `/dev/loop<N>`).
pub fn validate_disk_device_syntax(disk: &str) -> Result<(), String> {
    let Some(kname) = disk.strip_prefix("/dev/") else {
        return Err(format!("invalid block device path: {disk}"));
    };
    if kname.is_empty() || kname.len() > 32 || kname.contains('/') || kname.contains("..") {
        return Err(format!("invalid block device path: {disk}"));
    }
    let valid_letter_disk = |prefix: &str| -> bool {
        kname
            .strip_prefix(prefix)
            .map(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_lowercase()))
            .unwrap_or(false)
    };
    let valid_nvme = kname
        .strip_prefix("nvme")
        .and_then(|s| s.split_once('n'))
        .map(|(ctrl, ns)| {
            !ctrl.is_empty()
                && !ns.is_empty()
                && ctrl.chars().all(|c| c.is_ascii_digit())
                && ns.chars().all(|c| c.is_ascii_digit())
        })
        .unwrap_or(false);
    let valid_loop = kname
        .strip_prefix("loop")
        .map(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
        .unwrap_or(false);

    if !(valid_letter_disk("sd")
        || valid_letter_disk("vd")
        || valid_letter_disk("xvd")
        || valid_nvme
        || valid_loop)
    {
        return Err(format!(
            "unsupported block device syntax '{disk}' (expected whole-disk /dev/sd[a-z]+, /dev/vd[a-z]+, /dev/xvd[a-z]+, /dev/nvme<N>n<M>, or /dev/loop<N>)"
        ));
    }
    Ok(())
}

/// Computes a deterministic BLAKE3 `plan_hash` over normalized disk, RAID, network, and OS deployment parameters.
pub fn compute_plan_hash(req: &InstallPlanRequest) -> Result<String, String> {
    if req.disks.is_empty() {
        return Err("at least one target disk is required to build an installation plan".into());
    }
    for disk in &req.disks {
        validate_disk_device_syntax(disk)?;
    }

    let mut sorted_disks = req.disks.clone();
    sorted_disks.sort();
    sorted_disks.dedup();
    validate_raid_profile_disk_cardinality(&req.raid_profile, sorted_disks.len())?;

    validate_hostname(&req.hostname)?;
    if let Some(ref sq) = req.rootfs_squashfs {
        validate_rootfs_squashfs_path(sq)?;
    }
    if let Some(ref pw) = req.root_password_hash {
        validate_password_hash(pw)?;
    }
    if let Some(ref sk) = req.ssh_authorized_key {
        validate_ssh_public_key(sk)?;
    }
    if let Some(ref cidr) = req.ip_cidr {
        validate_ipv4_cidr(cidr)?;
    }
    if let Some(ref gw) = req.gateway {
        validate_ipv4_addr(gw)?;
    }
    if let Some(ref dns) = req.dns {
        validate_ipv4_addr(dns)?;
    }
    if (req.gateway.is_some() || req.dns.is_some()) && req.ip_cidr.is_none() {
        return Err("gateway/dns require ip_cidr to be set for static IPv4 configuration".into());
    }

    let effective_install_os = req.install_os || req.rootfs_squashfs.is_some();
    if effective_install_os
        && req.root_password_hash.is_none()
        && req.ssh_authorized_key.is_none()
    {
        return Err(
            "fail-closed: OS installation requires at least root_password_hash or ssh_authorized_key (refusing passwordless/default-password appliance)"
                .into(),
        );
    }

    let mut canonical = json!({
        "version": VERSION,
        "disks": sorted_disks,
        "raid_profile": req.raid_profile,
        "hostname": req.hostname,
        "cluster_role": req.cluster_role,
        "efi_size_mb": 1024,
        "boot_size_mb": 2048,
    });
    if effective_install_os
        || req.root_password_hash.is_some()
        || req.ssh_authorized_key.is_some()
        || req.ip_cidr.is_some()
        || req.gateway.is_some()
        || req.dns.is_some()
    {
        if let Some(obj) = canonical.as_object_mut() {
            obj.insert("install_os".into(), json!(effective_install_os));
            obj.insert("rootfs_squashfs".into(), json!(req.rootfs_squashfs));
            obj.insert("root_password_hash".into(), json!(req.root_password_hash));
            obj.insert("ssh_authorized_key".into(), json!(req.ssh_authorized_key));
            obj.insert("ip_cidr".into(), json!(req.ip_cidr));
            obj.insert("gateway".into(), json!(req.gateway));
            obj.insert("dns".into(), json!(req.dns));
        }
    }
    let serialized = serde_json::to_vec(&canonical).map_err(|e| e.to_string())?;
    let digest = blake3::hash(&serialized).to_hex().to_string();
    Ok(format!("blake3:{digest}"))
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

/// Computes the canonical Linux partition device path for a given disk and 1-based partition index.
/// Devices ending in an ASCII digit (e.g. `/dev/loop0`, `/dev/nvme0n1`) use the `p<N>` separator;
/// letter-suffixed devices (e.g. `/dev/sda`, `/dev/vda`) append `<N>` directly.
pub fn partition_path(disk: &str, part_num: u32) -> String {
    if disk
        .as_bytes()
        .last()
        .map(|b| b.is_ascii_digit())
        .unwrap_or(false)
    {
        format!("{disk}p{part_num}")
    } else {
        format!("{disk}{part_num}")
    }
}

/// Verifies that a target disk is a genuine unmounted block device under `/dev/` with no
/// mounted partitions, active swap, or active device-mapper/LVM holders (failing closed if
/// `/proc/mounts`, `/proc/swaps`, or `/sys/class/block/<dev>` cannot be inspected).
pub fn verify_safe_target_disk(disk: &str) -> Result<(), String> {
    if !disk.starts_with("/dev/") || disk.contains("..") {
        return Err(format!("invalid block device path: {disk}"));
    }
    let kname = disk.trim_start_matches("/dev/");
    if kname.is_empty() || kname.contains('/') {
        return Err(format!("unsupported nested device path: {disk}"));
    }
    let allowed_prefix = ["sd", "vd", "xvd", "nvme", "loop"];
    if !allowed_prefix.iter().any(|p| kname.starts_with(p)) {
        return Err(format!(
            "unsupported block device family for {disk}; expected /dev/sd*, /dev/vd*, /dev/xvd*, /dev/nvme*, or /dev/loop*"
        ));
    }

    let canon_path = fs::canonicalize(disk)
        .map_err(|e| format!("target block device {disk} cannot be canonicalized: {e}"))?;
    let canon_str = canon_path
        .to_str()
        .ok_or_else(|| format!("non-UTF8 canonical block device path for {disk}"))?
        .to_string();
    let canon_kname = canon_str.trim_start_matches("/dev/");
    if canon_kname.is_empty() || canon_kname.contains('/') {
        return Err(format!(
            "canonical block device '{canon_str}' for {disk} is not a top-level /dev/<kname> node"
        ));
    }

    let meta = fs::metadata(&canon_path)
        .map_err(|e| format!("target block device {disk} ({canon_str}) is not accessible: {e}"))?;
    if !meta.file_type().is_block_device() {
        return Err(format!("target path {disk} ({canon_str}) is not a block device"));
    }

    let matches_disk_or_partition = |dev_field: &str, base: &str| -> bool {
        if dev_field == base {
            return true;
        }
        let Some(rest) = dev_field.strip_prefix(base) else {
            return false;
        };
        let ends_digit = base
            .as_bytes()
            .last()
            .map(|b| b.is_ascii_digit())
            .unwrap_or(false);
        if ends_digit {
            rest.strip_prefix('p')
                .map(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()))
                .unwrap_or(false)
        } else {
            !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())
        }
    };

    let sys_block = PathBuf::from(format!("/sys/class/block/{canon_kname}"));
    if !sys_block.is_dir() {
        return Err(format!(
            "fail-closed: sysfs directory '{}' does not exist for block device {disk}",
            sys_block.display()
        ));
    }
    if sys_block.join("partition").exists() {
        return Err(format!(
            "target path {disk} ({canon_str}) is a partition, not a whole disk"
        ));
    }

    let mountinfo = fs::read_to_string("/proc/self/mountinfo").map_err(|e| {
        format!("fail-closed: unable to read /proc/self/mountinfo to verify {disk}: {e}")
    })?;
    verify_mountinfo_and_sysfs_against_target(
        disk,
        &canon_str,
        canon_kname,
        &mountinfo,
        Path::new("/sys"),
    )?;

    let mounts = fs::read_to_string("/proc/mounts")
        .map_err(|e| format!("fail-closed: unable to read /proc/mounts to verify {disk}: {e}"))?;
    for line in mounts.lines() {
        if let Some(dev_field) = line.split_whitespace().next() {
            if matches_disk_or_partition(dev_field, disk)
                || matches_disk_or_partition(dev_field, &canon_str)
            {
                return Err(format!(
                    "refusing to format active disk {disk}: partition {dev_field} is currently mounted"
                ));
            }
            if dev_field.starts_with("/dev/") && !is_virtual_dev_mount_source(dev_field) {
                match fs::canonicalize(dev_field) {
                    Ok(canon_src) => {
                        let resolved_str = canon_src.to_str().ok_or_else(|| {
                            format!("fail-closed: non-UTF8 canonical mount path for '{dev_field}'")
                        })?;
                        if matches_disk_or_partition(resolved_str, &canon_str) {
                            return Err(format!(
                                "refusing to format active disk {disk}: partition {dev_field} ({resolved_str}) is currently mounted"
                            ));
                        }
                        let src_kname = resolved_str.trim_start_matches("/dev/");
                        let src_sys = PathBuf::from(format!("/sys/class/block/{src_kname}"));
                        if src_sys.exists()
                            && sysfs_block_depends_on_target(&src_sys, canon_kname, 0)?
                        {
                            return Err(format!(
                                "refusing to format active disk {disk}: mounted device {dev_field} ({resolved_str}) depends on {canon_str}"
                            ));
                        }
                    }
                    Err(e) => {
                        // Allow an uncanonicalizable `/dev/*` alias (such as `/dev/root`) ONLY if
                        // `/proc/self/mountinfo` already resolved its non-zero `major:minor` in `/sys/dev/block`.
                        let resolved_via_mountinfo = mountinfo.lines().any(|mline| {
                            let f: Vec<&str> = mline.split_ascii_whitespace().collect();
                            if let Some(sep) = f.get(6..).and_then(|s| s.iter().position(|&t| t == "-")).map(|i| i + 6) {
                                if f.get(sep + 2) == Some(&dev_field) {
                                    if let Some((maj, _)) = f.get(2).and_then(|d| d.split_once(':')) {
                                        if maj.parse::<u32>().unwrap_or(0) != 0 {
                                            return Path::new(&format!("/sys/dev/block/{}", f[2])).exists();
                                        }
                                    }
                                }
                            }
                            false
                        });
                        if !resolved_via_mountinfo {
                            return Err(format!(
                                "fail-closed: unable to canonicalize mounted block device '{dev_field}' in /proc/mounts and no sysfs major:minor backing found: {e}"
                            ));
                        }
                    }
                }
            }
        }
    }

    let swaps = fs::read_to_string("/proc/swaps")
        .map_err(|e| format!("fail-closed: unable to read /proc/swaps to verify {disk}: {e}"))?;
    for line in swaps.lines().skip(1) {
        if let Some(dev_field) = line.split_whitespace().next() {
            if matches_disk_or_partition(dev_field, disk)
                || matches_disk_or_partition(dev_field, &canon_str)
            {
                return Err(format!(
                    "refusing to format active disk {disk}: active swap {dev_field} detected in /proc/swaps"
                ));
            }
            let canon_swap = fs::canonicalize(dev_field).map_err(|e| {
                format!(
                    "fail-closed: unable to canonicalize active swap device '{dev_field}' in /proc/swaps: {e}"
                )
            })?;
            let resolved_dev = canon_swap.to_str().ok_or_else(|| {
                format!("fail-closed: non-UTF8 canonical swap path for '{dev_field}'")
            })?;
            if matches_disk_or_partition(resolved_dev, &canon_str) {
                return Err(format!(
                    "refusing to format active disk {disk}: active swap {dev_field} ({resolved_dev}) detected in /proc/swaps"
                ));
            }
            let swap_kname = resolved_dev.trim_start_matches("/dev/");
            let swap_sys = PathBuf::from(format!("/sys/class/block/{swap_kname}"));
            if !swap_sys.exists() {
                return Err(format!(
                    "fail-closed: active swap '{dev_field}' ({resolved_dev}) missing in /sys/class/block"
                ));
            }
            if sysfs_block_depends_on_target(&swap_sys, canon_kname, 0)? {
                return Err(format!(
                    "refusing to format active disk {disk}: active swap '{dev_field}' ({resolved_dev}) depends on {canon_str}"
                ));
            }
        }
    }

    let check_holders = |dir: &Path| -> Result<(), String> {
        let holders = dir.join("holders");
        let mut entries = fs::read_dir(&holders).map_err(|e| {
            format!(
                "fail-closed: unable to read sysfs holders directory '{}': {e}",
                holders.display()
            )
        })?;
        if let Some(first_res) = entries.next() {
            let first = first_res.map_err(|e| {
                format!(
                    "fail-closed: error reading entry in '{}': {e}",
                    holders.display()
                )
            })?;
            return Err(format!(
                "refusing to format active disk {disk}: active kernel holder '{}' detected under {}",
                first.file_name().to_string_lossy(),
                holders.display()
            ));
        }
        Ok(())
    };
    check_holders(&sys_block)?;
    let sys_entries = fs::read_dir(&sys_block).map_err(|e| {
        format!(
            "fail-closed: unable to enumerate sysfs block directory '{}': {e}",
            sys_block.display()
        )
    })?;
    for entry_res in sys_entries {
        let entry = entry_res.map_err(|e| {
            format!(
                "fail-closed: error enumerating sysfs block directory '{}': {e}",
                sys_block.display()
            )
        })?;
        let fname = entry.file_name().to_string_lossy().to_string();
        if fname.starts_with(canon_kname) && entry.path().is_dir() {
            check_holders(&entry.path())?;
        }
    }

    // Also inspect `/sys/fs/btrfs/*/devices/*` to protect secondary members of mounted
    // multi-device Btrfs RAID filesystems that do not appear as the primary source in `/proc/mounts`.
    let sys_btrfs = Path::new("/sys/fs/btrfs");
    if sys_btrfs.exists() {
        let btrfs_entries = fs::read_dir(sys_btrfs).map_err(|e| {
            format!("fail-closed: unable to read /sys/fs/btrfs to verify {disk}: {e}")
        })?;
        for fs_res in btrfs_entries {
            let fs_entry = fs_res.map_err(|e| {
                format!("fail-closed: error reading /sys/fs/btrfs entry: {e}")
            })?;
            let devs_dir = fs_entry.path().join("devices");
            if devs_dir.is_dir() {
                let dev_entries = fs::read_dir(&devs_dir).map_err(|e| {
                    format!(
                        "fail-closed: unable to read Btrfs devices directory '{}': {e}",
                        devs_dir.display()
                    )
                })?;
                for dev_res in dev_entries {
                    let dev_entry = dev_res.map_err(|e| {
                        format!(
                            "fail-closed: error reading Btrfs device entry in '{}': {e}",
                            devs_dir.display()
                        )
                    })?;
                    let dev_kname = dev_entry.file_name().to_string_lossy().to_string();
                    let dev_path = format!("/dev/{dev_kname}");
                    if matches_disk_or_partition(&dev_path, disk)
                        || matches_disk_or_partition(&dev_path, &canon_str)
                        || sysfs_block_depends_on_target(&dev_entry.path(), canon_kname, 0)?
                    {
                        return Err(format!(
                            "refusing to format active disk {disk}: Btrfs filesystem '{}' actively holds member device {dev_path}",
                            fs_entry.file_name().to_string_lossy()
                        ));
                    }
                }
            }
        }
    }

    Ok(())
}

fn is_virtual_dev_mount_source(src: &str) -> bool {
    matches!(
        src,
        "/dev/pts" | "/dev/shm" | "/dev/mqueue" | "/dev/hugepages" | "/dev/fuse"
    )
}

fn is_safe_zero_major_fstype(fs_type: &str) -> bool {
    matches!(
        fs_type,
        "proc"
            | "sysfs"
            | "devtmpfs"
            | "devpts"
            | "tmpfs"
            | "ramfs"
            | "cgroup"
            | "cgroup2"
            | "pstore"
            | "bpf"
            | "tracefs"
            | "debugfs"
            | "securityfs"
            | "hugetlbfs"
            | "mqueue"
            | "fusectl"
            | "configfs"
            | "efivarfs"
            | "autofs"
            | "binfmt_misc"
            | "nsfs"
            | "rpc_pipefs"
            | "overlay"
            | "squashfs"
            | "iso9660"
            | "udf"
            | "9p"
            | "virtiofs"
            | "nfs"
            | "nfs4"
            | "cifs"
            | "smbfs"
            | "ceph"
            | "glusterfs"
            | "lustre"
            | "sockfs"
            | "pipefs"
            | "anon_inodefs"
            | "cpuset"
            | "drm"
            | "fuse"
    ) || fs_type.starts_with("fuse.")
}

fn verify_btrfs_sysfs_against_target(
    disk: &str,
    canon_str: &str,
    canon_kname: &str,
    mount_point: &str,
    mount_source: &str,
    sys_root: &Path,
) -> Result<(), String> {
    if kname_matches_disk_or_partition(mount_source, disk)
        || kname_matches_disk_or_partition(mount_source, canon_str)
    {
        return Err(format!(
            "refusing to format active disk {disk}: Btrfs mount '{mount_point}' ('{mount_source}') is on {canon_str}"
        ));
    }
    let sys_btrfs = sys_root.join("fs/btrfs");
    let btrfs_entries = fs::read_dir(&sys_btrfs).map_err(|e| {
        format!(
            "fail-closed: active Btrfs mount '{mount_point}' ('{mount_source}') present but '{}/fs/btrfs' is unreadable: {e}",
            sys_root.display()
        )
    })?;
    let mut inspected_devices = 0usize;
    for fs_res in btrfs_entries {
        let fs_entry = fs_res.map_err(|e| {
            format!("fail-closed: error reading '{}/fs/btrfs' entry: {e}", sys_root.display())
        })?;
        let fs_name = fs_entry.file_name().to_string_lossy().to_string();
        if fs_name == "features" || !fs_entry.path().is_dir() {
            continue;
        }
        let devs_dir = fs_entry.path().join("devices");
        if !devs_dir.is_dir() {
            continue;
        }
        let dev_entries = fs::read_dir(&devs_dir).map_err(|e| {
            format!(
                "fail-closed: unable to read Btrfs devices directory '{}': {e}",
                devs_dir.display()
            )
        })?;
        for dev_res in dev_entries {
            let dev_entry = dev_res.map_err(|e| {
                format!(
                    "fail-closed: error reading Btrfs device entry in '{}': {e}",
                    devs_dir.display()
                )
            })?;
            inspected_devices += 1;
            let dev_kname = dev_entry.file_name().to_string_lossy().to_string();
            let dev_path = format!("/dev/{dev_kname}");
            if kname_matches_disk_or_partition(&dev_path, disk)
                || kname_matches_disk_or_partition(&dev_path, canon_str)
                || kname_matches_disk_or_partition(&dev_kname, canon_kname)
                || sysfs_block_depends_on_target(&dev_entry.path(), canon_kname, 0)?
            {
                return Err(format!(
                    "refusing to format active disk {disk}: Btrfs filesystem '{fs_name}' on '{mount_point}' actively holds member device {dev_path}"
                ));
            }
        }
    }
    if inspected_devices == 0 {
        return Err(format!(
            "fail-closed: active Btrfs mount '{mount_point}' ('{mount_source}') has zero verifiable member devices under '{}/fs/btrfs'",
            sys_root.display()
        ));
    }
    Ok(())
}

fn kname_matches_disk_or_partition(kname: &str, target_kname: &str) -> bool {
    if kname == target_kname {
        return true;
    }
    let Some(rest) = kname.strip_prefix(target_kname) else {
        return false;
    };
    let ends_digit = target_kname
        .as_bytes()
        .last()
        .map(|b| b.is_ascii_digit())
        .unwrap_or(false);
    if ends_digit {
        rest.strip_prefix('p')
            .map(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()))
            .unwrap_or(false)
    } else {
        !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())
    }
}

/// Recursively inspects a sysfs block directory (e.g. `/sys/dev/block/8:1` or `/sys/class/block/dm-0`),
/// resolving symlinks, parent whole-disk directories, and `slaves/*` dependencies to determine
/// whether the block device is or depends on `target_kname` (fail-closed on I/O errors).
fn sysfs_block_depends_on_target(
    sys_dev_dir: &Path,
    target_kname: &str,
    depth: usize,
) -> Result<bool, String> {
    if depth > 16 {
        return Err(format!(
            "fail-closed: sysfs dependency recursion depth exceeded at '{}'",
            sys_dev_dir.display()
        ));
    }
    let canon = fs::canonicalize(sys_dev_dir).map_err(|e| {
        format!(
            "fail-closed: unable to canonicalize sysfs block path '{}': {e}",
            sys_dev_dir.display()
        )
    })?;
    if let Some(name) = canon.file_name().and_then(|s| s.to_str()) {
        if kname_matches_disk_or_partition(name, target_kname) {
            return Ok(true);
        }
    }
    if let Some(parent_name) = canon
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
    {
        if parent_name == target_kname {
            return Ok(true);
        }
    }
    let slaves_dir = canon.join("slaves");
    if slaves_dir.is_dir() {
        let entries = fs::read_dir(&slaves_dir).map_err(|e| {
            format!(
                "fail-closed: unable to read sysfs slaves directory '{}': {e}",
                slaves_dir.display()
            )
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                format!(
                    "fail-closed: error reading entry in '{}': {e}",
                    slaves_dir.display()
                )
            })?;
            if sysfs_block_depends_on_target(&entry.path(), target_kname, depth + 1)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Validates `/proc/self/mountinfo` against the target disk's `major:minor` numbers and sysfs
/// block dependency graph (`<sys_root>/class/block/<target_kname>` and `<sys_root>/dev/block/<maj>:<min>`).
/// Even if a mounted filesystem reports an absent or alias source like `/dev/root` on `ext4`,
/// its `major:minor` in `mountinfo` resolves through `<sys_root>/dev/block/<maj>:<min>` to the
/// underlying disk/partition or fails closed if unresolved.
fn verify_mountinfo_and_sysfs_against_target(
    disk: &str,
    canon_str: &str,
    canon_kname: &str,
    mountinfo_raw: &str,
    sys_root: &Path,
) -> Result<(), String> {
    let sys_block = sys_root.join("class/block").join(canon_kname);
    let mut target_dev_nums = std::collections::BTreeSet::new();
    let root_dev_num = fs::read_to_string(sys_block.join("dev"))
        .map_err(|e| {
            format!(
                "fail-closed: unable to read '{}/dev' for {disk}: {e}",
                sys_block.display()
            )
        })?
        .trim()
        .to_string();
    if root_dev_num.is_empty() {
        return Err(format!(
            "fail-closed: empty major:minor in '{}/dev'",
            sys_block.display()
        ));
    }
    target_dev_nums.insert(root_dev_num);

    let entries = fs::read_dir(&sys_block).map_err(|e| {
        format!(
            "fail-closed: unable to read sysfs directory '{}': {e}",
            sys_block.display()
        )
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            format!(
                "fail-closed: error reading sysfs directory '{}': {e}",
                sys_block.display()
            )
        })?;
        let fname = entry.file_name().to_string_lossy().to_string();
        if kname_matches_disk_or_partition(&fname, canon_kname) && entry.path().is_dir() {
            let part_dev_file = entry.path().join("dev");
            if part_dev_file.exists() {
                let pdev = fs::read_to_string(&part_dev_file)
                    .map_err(|e| {
                        format!(
                            "fail-closed: unable to read '{}': {e}",
                            part_dev_file.display()
                        )
                    })?
                    .trim()
                    .to_string();
                if !pdev.is_empty() {
                    target_dev_nums.insert(pdev);
                }
            }
        }
    }

    for line in mountinfo_raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let fields: Vec<&str> = trimmed.split_ascii_whitespace().collect();
        if fields.len() < 8 {
            return Err(format!(
                "fail-closed: malformed /proc/self/mountinfo line '{trimmed}'"
            ));
        }
        let sep_idx = fields[6..]
            .iter()
            .position(|&tok| tok == "-")
            .map(|idx| idx + 6)
            .ok_or_else(|| {
                format!("fail-closed: missing '-' separator in mountinfo line '{trimmed}'")
            })?;
        if sep_idx + 2 >= fields.len() {
            return Err(format!(
                "fail-closed: missing filesystem type or mount source in mountinfo line '{trimmed}'"
            ));
        }
        let dev_id = fields[2];
        let mount_point = fields[4];
        let fs_type = fields[sep_idx + 1];
        let mount_source = fields[sep_idx + 2];

        if target_dev_nums.contains(dev_id) {
            return Err(format!(
                "refusing to format active disk {disk}: mount '{mount_point}' ({mount_source}, dev {dev_id}) is on {canon_str}"
            ));
        }

        let (maj_str, _min_str) = dev_id.split_once(':').ok_or_else(|| {
            format!("fail-closed: invalid major:minor '{dev_id}' in mountinfo line '{trimmed}'")
        })?;
        let major: u32 = maj_str.parse().map_err(|e| {
            format!("fail-closed: non-numeric major in '{dev_id}' in mountinfo: {e}")
        })?;

        if major != 0 {
            let sys_dev_block = sys_root.join("dev/block").join(dev_id);
            if !sys_dev_block.exists() {
                return Err(format!(
                    "fail-closed: mounted block device {dev_id} ('{mount_source}' on '{mount_point}', fs={fs_type}) is missing in {}/dev/block",
                    sys_root.display()
                ));
            }
            if sysfs_block_depends_on_target(&sys_dev_block, canon_kname, 0)? {
                return Err(format!(
                    "refusing to format active disk {disk}: mount '{mount_point}' ('{mount_source}', dev {dev_id}) depends on {canon_str}"
                ));
            }
        } else if fs_type == "btrfs" {
            verify_btrfs_sysfs_against_target(
                disk,
                canon_str,
                canon_kname,
                mount_point,
                mount_source,
                sys_root,
            )?;
        } else if !is_safe_zero_major_fstype(fs_type) {
            return Err(format!(
                "refusing to format active disk {disk}: active '{fs_type}' pool/mount '{mount_point}' (source '{mount_source}', dev {dev_id}) cannot be proven disjoint from {canon_str}"
            ));
        } else if mount_source.starts_with("/dev/") && !is_virtual_dev_mount_source(mount_source) {
            let canon_src = fs::canonicalize(mount_source).map_err(|e| {
                format!(
                    "fail-closed: unresolved block mount source '{mount_source}' on '{mount_point}' (dev {dev_id}, fs={fs_type}): {e}"
                )
            })?;
            if let Some(src_str) = canon_src.to_str() {
                let src_kname = src_str.trim_start_matches("/dev/");
                let src_sys = sys_root.join("class/block").join(src_kname);
                if src_sys.exists() && sysfs_block_depends_on_target(&src_sys, canon_kname, 0)? {
                    return Err(format!(
                        "refusing to format active disk {disk}: mount '{mount_point}' ('{mount_source}') depends on {canon_str}"
                    ));
                }
            }
        }
    }
    Ok(())
}

fn sha256_digest(slices: &[&[u8]]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut total_len: u64 = 0;
    let mut buf = [0u8; 64];
    let mut buf_len = 0usize;

    let compress = |h: &mut [u32; 8], block: &[u8; 64]| {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    };

    for slice in slices {
        total_len = total_len.wrapping_add(slice.len() as u64);
        let mut idx = 0usize;
        while idx < slice.len() {
            let take = (64 - buf_len).min(slice.len() - idx);
            buf[buf_len..buf_len + take].copy_from_slice(&slice[idx..idx + take]);
            buf_len += take;
            idx += take;
            if buf_len == 64 {
                compress(&mut h, &buf);
                buf_len = 0;
            }
        }
    }

    buf[buf_len] = 0x80;
    buf_len += 1;
    if buf_len > 56 {
        buf[buf_len..64].fill(0);
        compress(&mut h, &buf);
        buf_len = 0;
    }
    buf[buf_len..56].fill(0);
    buf[56..64].copy_from_slice(&(total_len * 8).to_be_bytes());
    compress(&mut h, &buf);

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn parse_der_tlv(input: &[u8]) -> Result<(u8, usize, usize, &[u8]), String> {
    if input.len() < 2 {
        return Err("fail-closed: truncated ASN.1 DER TLV header".into());
    }
    let tag = input[0];
    let b1 = input[1] as usize;
    let (hdr_len, val_len) = if (b1 & 0x80) == 0 {
        (2usize, b1)
    } else {
        let num_octets = b1 & 0x7f;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err("fail-closed: invalid ASN.1 DER length octets".into());
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        (2 + num_octets, len)
    };
    let total = hdr_len.saturating_add(val_len);
    if total > input.len() {
        return Err("fail-closed: ASN.1 DER TLV exceeds buffer bounds".into());
    }
    Ok((tag, hdr_len, total, &input[hdr_len..total]))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Validates that `bytes` is a 64-bit x86_64 UEFI PE32+ application (`MZ`, `PE\0\0`,
/// `IMAGE_FILE_MACHINE_AMD64 = 0x8664`, `PE32+ = 0x020b`, `IMAGE_SUBSYSTEM_EFI_APPLICATION = 10`)
/// carrying a cryptographically valid PKCS#7 Authenticode `WIN_CERTIFICATE` (`wRevision = 0x0200`,
/// `wCertificateType = 0x0002`) in PE Optional Header Data Directory #4:
/// 1. Computes the canonical PE/COFF Authenticode SHA-256 image digest (excluding `CheckSum`,
///    Security Directory entry, and trailing Certificate Table) and verifies it matches the
///    digest embedded in `SpcIndirectDataContent` (`1.3.6.1.4.1.311.2.1.4`).
/// 2. Computes the SHA-256 digest of the `SpcIndirectDataContent` SEQUENCE value and verifies it
///    matches the PKCS#7 `messageDigest` (`1.2.840.113549.1.9.4`) authenticated attribute.
/// 3. Extracts the embedded X.509 signer public key via `openssl pkcs7` + `openssl x509` and
///    cryptographically verifies the RSA/X.509 signature (`encryptedDigest`) over the DER
///    `SET OF Attribute` (`authenticatedAttributes`) via `openssl dgst -sha256 -verify`.
pub fn verify_signed_pe_coff_efi_binary(bytes: &[u8]) -> Result<(u32, u32), String> {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return Err("fail-closed: EFI binary missing DOS MZ header".into());
    }
    let pe_off = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    if pe_off.saturating_add(24 + 152) > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return Err("fail-closed: EFI binary missing valid PE\\0\\0 signature".into());
    }
    let machine = u16::from_le_bytes([bytes[pe_off + 4], bytes[pe_off + 5]]);
    if machine != 0x8664 {
        return Err(format!(
            "fail-closed: EFI binary machine type 0x{machine:04x} is not x86_64 (0x8664)"
        ));
    }
    let opt_off = pe_off + 24;
    let opt_magic = u16::from_le_bytes([bytes[opt_off], bytes[opt_off + 1]]);
    if opt_magic != 0x020b {
        return Err(format!(
            "fail-closed: EFI binary optional header magic 0x{opt_magic:04x} is not PE32+ (0x020b)"
        ));
    }
    let subsystem = u16::from_le_bytes([bytes[opt_off + 68], bytes[opt_off + 69]]);
    if subsystem != 10 {
        return Err(format!(
            "fail-closed: EFI binary subsystem {subsystem} is not IMAGE_SUBSYSTEM_EFI_APPLICATION (10)"
        ));
    }
    let checksum_off = opt_off + 64;
    let secdir_off = opt_off + 144;
    let cert_off = u32::from_le_bytes([
        bytes[secdir_off],
        bytes[secdir_off + 1],
        bytes[secdir_off + 2],
        bytes[secdir_off + 3],
    ]);
    let cert_size = u32::from_le_bytes([
        bytes[secdir_off + 4],
        bytes[secdir_off + 5],
        bytes[secdir_off + 6],
        bytes[secdir_off + 7],
    ]);
    let c = cert_off as usize;
    let end = c.saturating_add(cert_size as usize);
    if cert_off == 0 || cert_size < 64 || c <= secdir_off + 8 || end != bytes.len() {
        return Err(format!(
            "fail-closed: EFI binary has missing, out-of-bounds, or trailing-bytes Authenticode certificate table (offset=0x{cert_off:x}, size={cert_size}, len={})",
            bytes.len()
        ));
    }
    let dw_len = u32::from_le_bytes([bytes[c], bytes[c + 1], bytes[c + 2], bytes[c + 3]]);
    let w_rev = u16::from_le_bytes([bytes[c + 4], bytes[c + 5]]);
    let w_type = u16::from_le_bytes([bytes[c + 6], bytes[c + 7]]);
    if dw_len < 64 || dw_len > cert_size || w_rev != 0x0200 || w_type != 0x0002 {
        return Err(format!(
            "fail-closed: invalid WIN_CERTIFICATE header (dwLength={dw_len}, wRevision=0x{w_rev:04x}, wCertificateType=0x{w_type:04x})"
        ));
    }

    // 1. Compute PE/COFF Authenticode SHA-256 image digest
    let pe_digest = sha256_digest(&[
        &bytes[..checksum_off],
        &bytes[checksum_off + 4..secdir_off],
        &bytes[secdir_off + 8..c],
    ]);

    // 2. Parse ASN.1 DER PKCS#7 SignedData and verify SpcIndirectDataContent + messageDigest
    let cert_raw = &bytes[c + 8..c + (dw_len as usize)];
    let (outer_tag, _, outer_total, _) = parse_der_tlv(cert_raw)?;
    if outer_tag != 0x30 {
        return Err("fail-closed: WIN_CERTIFICATE body is not an ASN.1 DER SEQUENCE".into());
    }
    let pkcs7_der = &cert_raw[..outer_total];
    const OID_PKCS7_SIGNED_DATA: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    const OID_SPC_INDIRECT_DATA: &[u8] = &[0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];
    const OID_MESSAGE_DIGEST: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];

    if find_subslice(pkcs7_der, OID_PKCS7_SIGNED_DATA).is_none() {
        return Err("fail-closed: PKCS#7 SignedData OID (1.2.840.113549.1.7.2) missing".into());
    }
    let spc_oid_pos = find_subslice(pkcs7_der, OID_SPC_INDIRECT_DATA).ok_or_else(|| {
        "fail-closed: Authenticode SPC_INDIRECT_DATA_OBJID (1.3.6.1.4.1.311.2.1.4) missing"
            .to_string()
    })?;
    let after_spc_oid = &pkcs7_der[spc_oid_pos + OID_SPC_INDIRECT_DATA.len()..];
    let (ctx0_tag, _, _, ctx0_val) = parse_der_tlv(after_spc_oid)?;
    if ctx0_tag != 0xa0 {
        return Err("fail-closed: missing [0] EXPLICIT wrapper around SpcIndirectDataContent".into());
    }
    let (spc_seq_tag, _, _, spc_seq_val) = parse_der_tlv(ctx0_val)?;
    if spc_seq_tag != 0x30 || spc_seq_val.len() < 34 {
        return Err("fail-closed: invalid SpcIndirectDataContent SEQUENCE".into());
    }
    let embedded_pe_digest_tlv = &spc_seq_val[spc_seq_val.len() - 34..];
    if embedded_pe_digest_tlv[0] != 0x04
        || embedded_pe_digest_tlv[1] != 0x20
        || embedded_pe_digest_tlv[2..34] != pe_digest
    {
        return Err(
            "fail-closed: PE/COFF Authenticode SHA-256 image digest mismatch against SpcIndirectDataContent"
                .into(),
        );
    }
    let spc_content_digest = sha256_digest(&[spc_seq_val]);

    // Locate authenticatedAttributes ([0] IMPLICIT, tag 0xA0) containing messageDigest
    let md_oid_pos = find_subslice(pkcs7_der, OID_MESSAGE_DIGEST)
        .ok_or_else(|| "fail-closed: PKCS#7 messageDigest OID (1.2.840.113549.1.9.4) missing".to_string())?;
    let after_md_oid = &pkcs7_der[md_oid_pos + OID_MESSAGE_DIGEST.len()..];
    let (md_set_tag, _, _, md_set_val) = parse_der_tlv(after_md_oid)?;
    if md_set_tag != 0x31 {
        return Err("fail-closed: invalid messageDigest SET in SignerInfo".into());
    }
    let (md_oct_tag, _, _, md_oct_val) = parse_der_tlv(md_set_val)?;
    if md_oct_tag != 0x04 || md_oct_val != spc_content_digest {
        return Err(
            "fail-closed: PKCS#7 messageDigest attribute does not match SHA-256(SpcIndirectDataContent)"
                .into(),
        );
    }

    // Locate the enclosing authenticatedAttributes [0] IMPLICIT TLV (tag 0xA0) and trailing encryptedDigest OCTET STRING
    let mut auth_attrs_range: Option<(usize, usize)> = None;
    for cand in (0..md_oid_pos).rev() {
        if pkcs7_der[cand] == 0xa0 {
            if let Ok((0xa0, _, total, _)) = parse_der_tlv(&pkcs7_der[cand..]) {
                let attr_end = cand + total;
                if attr_end > md_oid_pos + OID_MESSAGE_DIGEST.len() + 34 && attr_end < pkcs7_der.len() {
                    if let Ok((0x30, _, alg_total, _)) = parse_der_tlv(&pkcs7_der[attr_end..]) {
                        let sig_off = attr_end + alg_total;
                        if sig_off < pkcs7_der.len() && pkcs7_der[sig_off] == 0x04 {
                            auth_attrs_range = Some((cand, attr_end));
                            break;
                        }
                    }
                }
            }
        }
    }
    let (attr_start, attr_end) = auth_attrs_range.ok_or_else(|| {
        "fail-closed: unable to locate SignerInfo authenticatedAttributes and encryptedDigest".to_string()
    })?;
    let (_, _, alg_total, _) = parse_der_tlv(&pkcs7_der[attr_end..])?;
    let sig_tlv = &pkcs7_der[attr_end + alg_total..];
    let (sig_tag, _, _, sig_bytes) = parse_der_tlv(sig_tlv)?;
    if sig_tag != 0x04 || sig_bytes.len() < 256 {
        return Err("fail-closed: invalid or undersized SignerInfo encryptedDigest".into());
    }

    let mut auth_attrs_der = pkcs7_der[attr_start..attr_end].to_vec();
    auth_attrs_der[0] = 0x31; // RFC 2315 / PKCS#7 §9.3: IMPLICIT [0] replaced by EXPLICIT SET (0x31) for signature verification

    // 3. Extract X.509 signer public key and verify cryptographic signature via openssl
    let mut pkcs7_child = Command::new("openssl")
        .args(["pkcs7", "-inform", "DER", "-print_certs"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("fail-closed: failed spawning openssl pkcs7: {e}"))?;
    if let Some(mut stdin) = pkcs7_child.stdin.take() {
        stdin
            .write_all(pkcs7_der)
            .map_err(|e| format!("fail-closed: failed writing PKCS#7 DER to openssl: {e}"))?;
    }
    let pkcs7_out = pkcs7_child
        .wait_with_output()
        .map_err(|e| format!("fail-closed: failed waiting for openssl pkcs7: {e}"))?;
    if !pkcs7_out.status.success() || pkcs7_out.stdout.is_empty() {
        return Err(format!(
            "fail-closed: openssl pkcs7 rejected certificate chain: {}",
            String::from_utf8_lossy(&pkcs7_out.stderr).trim()
        ));
    }

    let mut x509_child = Command::new("openssl")
        .args(["x509", "-pubkey", "-noout"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("fail-closed: failed spawning openssl x509: {e}"))?;
    if let Some(mut stdin) = x509_child.stdin.take() {
        stdin
            .write_all(&pkcs7_out.stdout)
            .map_err(|e| format!("fail-closed: failed writing X.509 cert to openssl: {e}"))?;
    }
    let x509_out = x509_child
        .wait_with_output()
        .map_err(|e| format!("fail-closed: failed waiting for openssl x509: {e}"))?;
    if !x509_out.status.success() || x509_out.stdout.is_empty() {
        return Err(format!(
            "fail-closed: openssl x509 failed extracting signer public key: {}",
            String::from_utf8_lossy(&x509_out.stderr).trim()
        ));
    }

    struct PrivateTempDirGuard(PathBuf);
    impl Drop for PrivateTempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let mut rand_bytes = [0u8; 16];
    {
        let mut urandom = fs::File::open("/dev/urandom")
            .map_err(|e| format!("fail-closed: open /dev/urandom failed: {e}"))?;
        std::io::Read::read_exact(&mut urandom, &mut rand_bytes)
            .map_err(|e| format!("fail-closed: read /dev/urandom failed: {e}"))?;
    }
    let rand_hex: String = rand_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let pid = std::process::id();
    let work_dir = std::env::temp_dir().join(format!("podmesh-efi-verify-{pid}-{rand_hex}"));
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&work_dir)
            .map_err(|e| {
                format!(
                    "fail-closed: create exclusive 0700 temp dir {} failed: {e}",
                    work_dir.display()
                )
            })?;
    }
    let _work_dir_guard = PrivateTempDirGuard(work_dir.clone());
    let pub_path = work_dir.join("pubkey.pem");
    let sig_path = work_dir.join("signature.bin");
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut pub_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&pub_path)
            .map_err(|e| format!("fail-closed: create_new temp pubkey failed: {e}"))?;
        pub_file
            .write_all(&x509_out.stdout)
            .map_err(|e| format!("fail-closed: write temp pubkey failed: {e}"))?;
        let mut sig_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&sig_path)
            .map_err(|e| format!("fail-closed: create_new temp sig failed: {e}"))?;
        sig_file
            .write_all(sig_bytes)
            .map_err(|e| format!("fail-closed: write temp sig failed: {e}"))?;
    }

    let mut dgst_child = Command::new("openssl")
        .args([
            "dgst",
            "-sha256",
            "-verify",
            &pub_path.to_string_lossy(),
            "-signature",
            &sig_path.to_string_lossy(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("fail-closed: failed spawning openssl dgst: {e}"))?;
    if let Some(mut stdin) = dgst_child.stdin.take() {
        stdin
            .write_all(&auth_attrs_der)
            .map_err(|e| format!("fail-closed: failed writing authenticatedAttributes: {e}"))?;
    }
    let dgst_out = dgst_child
        .wait_with_output()
        .map_err(|e| format!("fail-closed: failed waiting for openssl dgst: {e}"))?;
    if !dgst_out.status.success() {
        return Err(format!(
            "fail-closed: Authenticode RSA-SHA256 cryptographic signature verification failed: {}",
            String::from_utf8_lossy(&dgst_out.stderr).trim()
        ));
    }

    Ok((cert_off, cert_size))
}

fn query_blkid_uuid(dev: &str) -> Result<String, String> {
    let out = Command::new("blkid")
        .args(["-p", "-s", "UUID", "-o", "value", dev])
        .output()
        .map_err(|e| format!("failed to execute blkid -p on {dev}: {e}"))?;
    let uuid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || uuid.is_empty() {
        return Err(format!(
            "fail-closed: unable to probe filesystem UUID on {dev}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(uuid)
}

fn resolve_rootfs_squashfs(explicit: Option<&str>) -> Result<PathBuf, String> {
    if let Some(raw) = explicit {
        validate_rootfs_squashfs_path(raw)?;
        let p = PathBuf::from(raw);
        let meta = fs::symlink_metadata(&p)
            .map_err(|e| format!("fail-closed: rootfs_squashfs '{raw}' not accessible: {e}"))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "fail-closed: rootfs_squashfs '{raw}' must be a regular file (not a symlink)"
            ));
        }
        return Ok(p);
    }

    let candidates = [
        "/run/live/medium/live/appliance-rootfs.squashfs",
        "/run/live/medium/live/filesystem.squashfs",
        "/cdrom/live/appliance-rootfs.squashfs",
        "/cdrom/live/filesystem.squashfs",
        "/usr/share/podmesh-installer/appliance-rootfs.squashfs",
    ];
    for cand in candidates {
        let p = Path::new(cand);
        if let Ok(meta) = fs::symlink_metadata(p) {
            if !meta.file_type().is_symlink() && meta.is_file() {
                return Ok(p.to_path_buf());
            }
        }
    }
    Err(
        "fail-closed: install_os requested but no Debian 13 appliance SquashFS image found under /run/live/medium/live/ or /cdrom/live/"
            .to_string(),
    )
}

struct OsMountGuard {
    mounts: Vec<PathBuf>,
    root_dir: PathBuf,
}

impl OsMountGuard {
    fn new(root_dir: PathBuf) -> Self {
        Self {
            mounts: Vec::new(),
            root_dir,
        }
    }

    fn mount(&mut self, args: &[&str], target: PathBuf) -> Result<(), String> {
        fs::create_dir_all(&target)
            .map_err(|e| format!("failed creating mountpoint {}: {e}", target.display()))?;
        let mut cmd = Command::new("mount");
        cmd.args(args).arg(&target);
        let out = cmd
            .output()
            .map_err(|e| format!("failed spawning mount onto {}: {e}", target.display()))?;
        if !out.status.success() {
            return Err(format!(
                "mount onto {} failed: {}",
                target.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        self.mounts.push(target);
        Ok(())
    }

    fn teardown(&mut self) -> Result<(), String> {
        let _ = Command::new("sync").output();
        let mut first_err: Option<String> = None;
        while let Some(m) = self.mounts.pop() {
            let out = Command::new("umount").arg(&m).output();
            let ok = out.as_ref().map(|o| o.status.success()).unwrap_or(false);
            if !ok {
                let _ = Command::new("umount").args(["-l"]).arg(&m).output();
                if first_err.is_none() {
                    let msg = out
                        .map(|o| String::from_utf8_lossy(&o.stderr).trim().to_string())
                        .unwrap_or_else(|e| e.to_string());
                    first_err = Some(format!("failed cleanly unmounting {}: {msg}", m.display()));
                }
            }
        }
        let _ = fs::remove_dir(&self.root_dir);
        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(())
    }
}

impl Drop for OsMountGuard {
    fn drop(&mut self) {
        let _ = self.teardown();
    }
}

fn mkdir_public_dir(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| format!("mkdir {}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("chmod 0755 {}: {e}", path.display()))
}

fn write_public_file(path: &Path, contents: impl AsRef<[u8]>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        mkdir_public_dir(parent)?;
    }
    fs::write(path, contents).map_err(|e| format!("write {}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644))
        .map_err(|e| format!("chmod 0644 {}: {e}", path.display()))
}

fn enforce_and_verify_nodatacow_dir(dir: &Path) -> Result<(), String> {
    let chattr_out = Command::new("chattr")
        .args(["+C", &dir.to_string_lossy()])
        .output()
        .map_err(|e| format!("fail-closed: chattr +C on {}: {e}", dir.display()))?;
    if !chattr_out.status.success() {
        return Err(format!(
            "fail-closed: chattr +C failed on {}: {}",
            dir.display(),
            String::from_utf8_lossy(&chattr_out.stderr).trim()
        ));
    }
    let lsattr_out = Command::new("lsattr")
        .args(["-d", &dir.to_string_lossy()])
        .output()
        .map_err(|e| format!("fail-closed: lsattr -d on {}: {e}", dir.display()))?;
    let flags = String::from_utf8_lossy(&lsattr_out.stdout)
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string();
    if !lsattr_out.status.success() || !flags.contains('C') {
        return Err(format!(
            "fail-closed: nodatacow (+C) missing on {} (observed '{flags}')",
            dir.display()
        ));
    }
    Ok(())
}

fn sync_and_umount_checked(mnt: &Path) -> Result<(), String> {
    let sync_out = Command::new("sync")
        .output()
        .map_err(|e| format!("failed spawning sync for {}: {e}", mnt.display()))?;
    if !sync_out.status.success() {
        return Err(format!("sync failed before unmounting {}", mnt.display()));
    }
    let umount_out = Command::new("umount")
        .arg(mnt)
        .output()
        .map_err(|e| format!("failed spawning umount on {}: {e}", mnt.display()))?;
    if !umount_out.status.success() {
        let _ = Command::new("umount").args(["-l"]).arg(mnt).output();
        let _ = fs::remove_dir(mnt);
        return Err(format!(
            "fail-closed: umount failed on {}: {}",
            mnt.display(),
            String::from_utf8_lossy(&umount_out.stderr).trim()
        ));
    }
    let _ = fs::remove_dir(mnt);
    Ok(())
}

fn stage_signed_esp_partition(
    p1: &str,
    disk_idx: usize,
    tag: &str,
    shim_bytes: Option<&[u8]>,
    mm_bytes: Option<&[u8]>,
    grub_efi_bytes: &[u8],
    grub_cfg: &str,
) -> Result<(), String> {
    let efi_mnt = PathBuf::from(format!(
        "/run/podmesh/mnt-efi-{tag}-{}-{disk_idx}",
        std::process::id()
    ));
    fs::create_dir_all(&efi_mnt).map_err(|e| format!("mkdir {}: {e}", efi_mnt.display()))?;
    let m_out = Command::new("mount")
        .args(["-t", "vfat", p1, &efi_mnt.to_string_lossy()])
        .output()
        .map_err(|e| format!("mount EFI {p1}: {e}"))?;
    if !m_out.status.success() {
        let _ = fs::remove_dir(&efi_mnt);
        return Err(format!(
            "mount EFI {p1} failed: {}",
            String::from_utf8_lossy(&m_out.stderr).trim()
        ));
    }
    let stage_res = (|| -> Result<(), String> {
        let d_boot = efi_mnt.join("EFI/BOOT");
        let d_deb = efi_mnt.join("EFI/debian");
        let d_pm = efi_mnt.join("EFI/podmesh");
        fs::create_dir_all(&d_boot).map_err(|e| e.to_string())?;
        fs::create_dir_all(&d_deb).map_err(|e| e.to_string())?;
        fs::create_dir_all(&d_pm).map_err(|e| e.to_string())?;

        if let Some(sb) = shim_bytes {
            fs::write(d_boot.join("BOOTX64.EFI"), sb).map_err(|e| e.to_string())?;
            fs::write(d_boot.join("grubx64.efi"), grub_efi_bytes).map_err(|e| e.to_string())?;
            fs::write(d_deb.join("shimx64.efi"), sb).map_err(|e| e.to_string())?;
            if let Some(mm) = mm_bytes {
                fs::write(d_boot.join("mmx64.efi"), mm).map_err(|e| e.to_string())?;
                fs::write(d_deb.join("mmx64.efi"), mm).map_err(|e| e.to_string())?;
            }
        } else {
            fs::write(d_boot.join("BOOTX64.EFI"), grub_efi_bytes).map_err(|e| e.to_string())?;
        }
        fs::write(d_deb.join("grubx64.efi"), grub_efi_bytes).map_err(|e| e.to_string())?;
        fs::write(d_pm.join("grubx64.efi"), grub_efi_bytes).map_err(|e| e.to_string())?;

        fs::write(d_deb.join("grub.cfg"), grub_cfg).map_err(|e| e.to_string())?;
        fs::write(d_boot.join("grub.cfg"), grub_cfg).map_err(|e| e.to_string())?;
        fs::write(d_pm.join("grub.cfg"), grub_cfg).map_err(|e| e.to_string())?;
        Ok(())
    })();
    let umount_res = sync_and_umount_checked(&efi_mnt);
    stage_res?;
    umount_res?;
    Ok(())
}

fn render_boot_grub_cfg(
    hostname: &str,
    kver: &str,
    boot_uuid: &str,
    btrfs_uuid: &str,
    redundant_raid: bool,
) -> String {
    let rootflags = if redundant_raid {
        "subvol=@root,degraded"
    } else {
        "subvol=@root"
    };
    format!(
        "if serial --unit=0 --speed=115200; then\n\
           terminal_input --append serial\n\
           terminal_output --append serial\n\
         fi\n\
         set default=0\n\
         set timeout=3\n\
         \n\
         menuentry \"PodMesh & MeshFS Sovereign Appliance v{VERSION} — Debian 13 ({hostname})\" {{\n\
           insmod gzio\n\
           insmod part_gpt\n\
           insmod ext2\n\
           insmod search_fs_uuid\n\
           insmod search_label\n\
           search --no-floppy --fs-uuid --set=root {boot_uuid}\n\
           if [ -z \"$root\" ]; then search --no-floppy --label --set=root PODMESH_BOOT; fi\n\
           linux /vmlinuz-{kver} root=UUID={btrfs_uuid} rootflags={rootflags} rw console=ttyS0,115200n8 console=tty0\n\
           initrd /initrd.img-{kver}\n\
         }}\n\
         \n\
         menuentry \"PodMesh & MeshFS Sovereign Appliance — Recovery Mode ({hostname})\" {{\n\
           insmod gzio\n\
           insmod part_gpt\n\
           insmod ext2\n\
           insmod search_fs_uuid\n\
           insmod search_label\n\
           search --no-floppy --fs-uuid --set=root {boot_uuid}\n\
           if [ -z \"$root\" ]; then search --no-floppy --label --set=root PODMESH_BOOT; fi\n\
           linux /vmlinuz-{kver} root=UUID={btrfs_uuid} rootflags={rootflags} rw single console=ttyS0,115200n8 console=tty0\n\
           initrd /initrd.img-{kver}\n\
         }}\n"
    )
}

/// Deploys the complete Debian 13 + PodMesh v2.5.3 appliance operating system onto the
/// newly provisioned Btrfs subvolumes (`@root`, `@var`, `@var_shaper`, `@mariadb_hot`,
/// `@meshfs`, `@meshfs_cas`, `@pmbs_backups`), mirrored `/boot` (`ext4`), and mirrored `/boot/efi` (`FAT32`),
/// installing both Authenticode-verified UEFI (`shimx64.efi.signed` + `grubx64.efi.signed`) and
/// Legacy BIOS (`grub-install --target=i386-pc`) bootloaders across all disks.
fn deploy_appliance_os(
    plan: &InstallPlan,
    efi_devices: &[String],
    boot_devices: &[String],
    btrfs_devices: &[String],
    host_grub_efi_bytes: &[u8],
    host_shim_bytes: &[u8],
) -> Result<Value, String> {
    let squashfs_path = resolve_rootfs_squashfs(plan.rootfs_squashfs.as_deref())?;
    let btrfs_dev = &btrfs_devices[0];
    let btrfs_uuid = query_blkid_uuid(btrfs_dev)?;

    let mut boot_uuids = Vec::with_capacity(boot_devices.len());
    for bd in boot_devices {
        boot_uuids.push(query_blkid_uuid(bd)?);
    }
    let mut efi_uuids = Vec::with_capacity(efi_devices.len());
    for ed in efi_devices {
        efi_uuids.push(query_blkid_uuid(ed)?);
    }

    let redundant_raid = plan.disks.len() > 1
        && matches!(
            plan.raid_profile.as_str(),
            "RAID1" | "RAID10" | "RAID5" | "RAID6"
        );

    let target_dir = PathBuf::from(format!("/run/podmesh/mnt-os-{}", std::process::id()));
    let mut guard = OsMountGuard::new(target_dir.clone());

    // 1. Mount @root and all canonical Btrfs subvolumes + primary /boot BEFORE extracting SquashFS.
    // Note: Do NOT pass superblock-conflicting `nodatacow` in `-o`; @mariadb_hot uses `chattr +C` (`FS_NOCOW_FL`).
    // Do NOT mount `vfat` `/boot/efi` during `unsquashfs` so `chown`/`chmod` never fail on FAT32.
    guard.mount(
        &["-t", "btrfs", "-o", "subvol=@root,compress=zstd:3", btrfs_dev],
        target_dir.clone(),
    )?;
    guard.mount(
        &["-t", "btrfs", "-o", "subvol=@,compress=zstd:3", btrfs_dev],
        target_dir.join(".btrfs-toplevel"),
    )?;
    guard.mount(
        &["-t", "btrfs", "-o", "subvol=@var,compress=zstd:3", btrfs_dev],
        target_dir.join("var"),
    )?;
    guard.mount(
        &["-t", "btrfs", "-o", "subvol=@meshfs,compress=zstd:3", btrfs_dev],
        target_dir.join("meshfs"),
    )?;
    guard.mount(
        &["-t", "btrfs", "-o", "subvol=@var_shaper,compress=zstd:3", btrfs_dev],
        target_dir.join("var/lib/shaper"),
    )?;
    guard.mount(
        &["-t", "btrfs", "-o", "subvol=@mariadb_hot", btrfs_dev],
        target_dir.join("var/lib/mysql"),
    )?;
    // Enforce & verify FS_NOCOW_FL (+C) on empty @mariadb_hot BEFORE SquashFS writes any files!
    enforce_and_verify_nodatacow_dir(&target_dir.join("var/lib/mysql"))?;

    guard.mount(
        &["-t", "btrfs", "-o", "subvol=@meshfs_cas,compress=zstd:3", btrfs_dev],
        target_dir.join("var/lib/meshfs"),
    )?;
    guard.mount(
        &["-t", "btrfs", "-o", "subvol=@pmbs_backups,compress=zstd:3", btrfs_dev],
        target_dir.join("var/lib/pmbs"),
    )?;
    guard.mount(&["-t", "ext4", &boot_devices[0]], target_dir.join("boot"))?;

    // 2. Extract Debian 13 + PodMesh v2.5.3 SquashFS image into target tree
    let unsq_out = Command::new("unsquashfs")
        .args([
            "-f",
            "-no-progress",
            "-d",
            &target_dir.to_string_lossy(),
            &squashfs_path.to_string_lossy(),
        ])
        .output()
        .map_err(|e| format!("failed spawning unsquashfs: {e}"))?;
    if !unsq_out.status.success() {
        return Err(format!(
            "unsquashfs extraction failed: {}",
            String::from_utf8_lossy(&unsq_out.stderr).trim()
        ));
    }

    // Re-assert and verify nodatacow (+C) on @mariadb_hot after rootfs extraction, and create /boot/efi (0755)
    enforce_and_verify_nodatacow_dir(&target_dir.join("var/lib/mysql"))?;
    mkdir_public_dir(&target_dir.join("boot/efi"))?;
    fs::set_permissions(&target_dir, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("chmod 0755 /: {e}"))?;

    // 3. Remove Live-ISO-only units/hooks so the installed node boots as a clean server appliance
    for rel_live in [
        "etc/systemd/system/podmesh-live-installer.service",
        "etc/systemd/system/multi-user.target.wants/podmesh-live-installer.service",
        "etc/systemd/system/podmesh-live-rescue.service",
        "etc/systemd/system/multi-user.target.wants/podmesh-live-rescue.service",
        "etc/systemd/system/getty@tty1.service.d/live-installer.conf",
        "etc/systemd/system/serial-getty@ttyS0.service.d/live-installer.conf",
        "etc/initramfs-tools/hooks/podmesh-live-iso",
        "etc/initramfs-tools/scripts/init-top/podmesh-live-iso",
        "etc/initramfs-tools/scripts/init-bottom/podmesh-live-iso",
        "usr/local/sbin/podmesh-live-autostart",
    ] {
        let p = target_dir.join(rel_live);
        let _ = fs::remove_file(&p);
    }

    // 4. Write /etc/hostname, /etc/hosts, fresh /etc/machine-id, and UUID-pinned /etc/fstab with explicit 0644 perms
    write_public_file(&target_dir.join("etc/hostname"), format!("{}\n", plan.hostname))?;
    write_public_file(
        &target_dir.join("etc/hosts"),
        format!(
            "127.0.0.1\tlocalhost\n127.0.1.1\t{}\n::1\t\tlocalhost ip6-localhost ip6-loopback\n",
            plan.hostname
        ),
    )?;
    write_public_file(&target_dir.join("etc/machine-id"), b"")?;
    let _ = fs::remove_file(target_dir.join("var/lib/dbus/machine-id"));

    let deg_opt = if redundant_raid { ",degraded" } else { "" };
    let boot_uuid_0 = &boot_uuids[0];
    let efi_uuid_0 = &efi_uuids[0];
    let fstab = format!(
        "# PodMesh & MeshFS v{VERSION} Sovereign Appliance /etc/fstab (8 Canonical Btrfs Subvolumes)\n\
         UUID={btrfs_uuid}  /                  btrfs  subvol=@root,compress=zstd:3{deg_opt},noatime        0 0\n\
         UUID={btrfs_uuid}  /.btrfs-toplevel   btrfs  subvol=@,compress=zstd:3{deg_opt},noatime,nofail     0 0\n\
         UUID={btrfs_uuid}  /var               btrfs  subvol=@var,compress=zstd:3{deg_opt},noatime         0 0\n\
         UUID={btrfs_uuid}  /meshfs            btrfs  subvol=@meshfs,compress=zstd:3{deg_opt},noatime      0 0\n\
         UUID={btrfs_uuid}  /var/lib/shaper    btrfs  subvol=@var_shaper,compress=zstd:3{deg_opt},noatime  0 0\n\
         UUID={btrfs_uuid}  /var/lib/mysql     btrfs  subvol=@mariadb_hot{deg_opt},noatime                 0 0\n\
         UUID={btrfs_uuid}  /var/lib/meshfs    btrfs  subvol=@meshfs_cas,compress=zstd:3{deg_opt},noatime  0 0\n\
         UUID={btrfs_uuid}  /var/lib/pmbs      btrfs  subvol=@pmbs_backups,compress=zstd:3{deg_opt},noatime 0 0\n\
         UUID={boot_uuid_0} /boot              ext4   defaults,noatime,nofail                              0 2\n\
         UUID={efi_uuid_0}  /boot/efi          vfat   umask=0077,nofail                                    0 1\n"
    );
    write_public_file(&target_dir.join("etc/fstab"), fstab)?;

    // 5. Networking (DHCP default or static IPv4) + fast 10s wait-online + systemd-resolved stub symlink
    let net_cfg = if let Some(ref cidr) = plan.ip_cidr {
        let mut s = format!(
            "[Match]\nName=en* eth*\n\n[Network]\nAddress={cidr}\nIPv6AcceptRA=yes\n"
        );
        if let Some(ref gw) = plan.gateway {
            s.push_str(&format!("Gateway={gw}\n"));
        }
        if let Some(ref dns) = plan.dns {
            s.push_str(&format!("DNS={dns}\n"));
        } else {
            s.push_str("DNS=1.1.1.1\nDNS=9.9.9.9\n");
        }
        s
    } else {
        "[Match]\nName=en* eth*\n\n[Network]\nDHCP=yes\nIPv6AcceptRA=yes\n".to_string()
    };
    let _ = fs::remove_file(target_dir.join("etc/systemd/network/20-podmesh-wired-dhcp.network"));
    write_public_file(
        &target_dir.join("etc/systemd/network/20-podmesh-wired.network"),
        net_cfg,
    )?;
    write_public_file(
        &target_dir.join("etc/systemd/system/systemd-networkd-wait-online.service.d/timeout.conf"),
        "[Service]\nExecStart=\nExecStart=/usr/lib/systemd/systemd-networkd-wait-online --any --timeout=10\n",
    )?;
    let resolv_path = target_dir.join("etc/resolv.conf");
    let _ = fs::remove_file(&resolv_path);
    let _ = std::os::unix::fs::symlink("../run/systemd/resolve/stub-resolv.conf", &resolv_path);

    // Clean any build-time SSH host keys and generate unique ones on first boot
    if let Ok(entries) = fs::read_dir(target_dir.join("etc/ssh")) {
        for ent in entries.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if name.starts_with("ssh_host_") {
                let _ = fs::remove_file(ent.path());
            }
        }
    }
    let ssh_keygen_unit = "[Unit]\n\
        Description=Generate Unique OpenSSH Host Keys on First Appliance Boot\n\
        Before=ssh.service sshd.service\n\
        ConditionPathExists=!/etc/ssh/ssh_host_ed25519_key\n\
        \n\
        [Service]\n\
        Type=oneshot\n\
        ExecStart=/usr/bin/ssh-keygen -A\n\
        RemainAfterExit=yes\n\
        \n\
        [Install]\n\
        WantedBy=multi-user.target\n";
    write_public_file(
        &target_dir.join("usr/lib/systemd/system/podmesh-ssh-keygen.service"),
        ssh_keygen_unit,
    )?;

    write_public_file(
        &target_dir.join("etc/issue"),
        format!(
            "\n======================================================================\n\
             PodMesh & MeshFS Sovereign Appliance v{VERSION} — Debian 13 (Trixie)\n\
             Node: {}   Role: {}   IPv4: \\4\n\
             CLI : podmesh-ctl --version | meshfs --help | pmbs --help\n\
             ======================================================================\n\n",
            plan.hostname, plan.cluster_role
        ),
    )?;

    // Install kernel postinst hook on multi-disk nodes so future apt kernel upgrades mirror /boot across all disks
    if boot_devices.len() > 1 {
        let mut sync_script = String::from(
            "#!/usr/bin/env bash\nset -euo pipefail\nPRIMARY_UUID=\"$(findmnt -n -o UUID /boot 2>/dev/null || true)\"\n",
        );
        for (idx, bd) in boot_devices.iter().enumerate().skip(1) {
            let sec_uuid = &boot_uuids[idx];
            sync_script.push_str(&format!(
                "if [ -b \"{bd}\" ]; then\n  M=\"$(mktemp -d /run/podmesh-bootsync.XXXXXX)\"\n  if mount -t ext4 \"{bd}\" \"$M\" 2>/dev/null; then\n    cp -a /boot/. \"$M/\"\n    if [ -n \"$PRIMARY_UUID\" ] && [ -f \"$M/grub/grub.cfg\" ]; then\n      sed -i \"s/${{PRIMARY_UUID}}/{sec_uuid}/g\" \"$M/grub/grub.cfg\" || true\n    fi\n    sync\n    umount \"$M\" || true\n  fi\n  rmdir \"$M\" 2>/dev/null || true\nfi\n"
            ));
        }
        let hook_path = target_dir.join("etc/kernel/postinst.d/zz-podmesh-sync-boot");
        write_public_file(&hook_path, sync_script)?;
        fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod 0755 {}: {e}", hook_path.display()))?;
    }

    // Ensure initramfs includes Btrfs, VirtIO, Hyper-V (Gen1 + Gen2 keyboard/DRM), NVMe, and SATA drivers
    let required_mods = "\
btrfs\n\
zstd_compress\n\
xor\n\
raid6_pq\n\
virtio_pci\n\
virtio_blk\n\
virtio_scsi\n\
virtio_net\n\
hv_vmbus\n\
hv_storvsc\n\
hv_netvsc\n\
hyperv_keyboard\n\
hyperv_drm\n\
nvme\n\
ahci\n\
sd_mod\n\
ext4\n\
vfat\n\
nls_cp437\n\
nls_ascii\n";
    write_public_file(&target_dir.join("etc/initramfs-tools/modules"), required_mods)?;

    // Read signed UEFI binaries from target rootfs first (avoids Proxmox host /EFI/proxmox prefix contamination)
    let target_grub_efi_path = target_dir.join("usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed");
    let final_grub_efi_bytes = if target_grub_efi_path.is_file() {
        let b = fs::read(&target_grub_efi_path)
            .map_err(|e| format!("read target grubx64.efi.signed: {e}"))?;
        verify_signed_pe_coff_efi_binary(&b)?;
        b
    } else {
        host_grub_efi_bytes.to_vec()
    };

    let target_shim_path = target_dir.join("usr/lib/shim/shimx64.efi.signed");
    let final_shim_bytes = if target_shim_path.is_file() {
        let b = fs::read(&target_shim_path)
            .map_err(|e| format!("read target shimx64.efi.signed: {e}"))?;
        verify_signed_pe_coff_efi_binary(&b)?;
        b
    } else {
        host_shim_bytes.to_vec()
    };

    let target_mm_path = target_dir.join("usr/lib/shim/mmx64.efi.signed");
    let final_mm_bytes = if target_mm_path.is_file() {
        fs::read(&target_mm_path).ok()
    } else {
        fs::read("/usr/lib/shim/mmx64.efi.signed").ok()
    };

    // 6. Bind-mount virtual filesystems for chroot configuration, initramfs, and GRUB BIOS install
    guard.mount(&["--bind", "/dev"], target_dir.join("dev"))?;
    guard.mount(&["--bind", "/dev/pts"], target_dir.join("dev/pts"))?;
    guard.mount(&["-t", "proc", "proc"], target_dir.join("proc"))?;
    guard.mount(&["-t", "sysfs", "sysfs"], target_dir.join("sys"))?;
    guard.mount(&["--bind", "/run"], target_dir.join("run"))?;

    // Set root password via `chpasswd -e` stdin (never exposing hash in `/proc/<pid>/cmdline` argv!)
    if let Some(ref pw_hash) = plan.root_password_hash {
        let mut child = Command::new("chroot")
            .args([&target_dir.to_string_lossy(), "chpasswd", "-e"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("chroot chpasswd -e spawn failed: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(format!("root:{pw_hash}\n").as_bytes())
                .map_err(|e| format!("failed writing to chpasswd -e stdin: {e}"))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("chroot chpasswd -e wait failed: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "chroot chpasswd -e failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    } else {
        let lock_out = Command::new("chroot")
            .args([&target_dir.to_string_lossy(), "passwd", "-l", "root"])
            .output()
            .map_err(|e| format!("chroot passwd -l root failed: {e}"))?;
        if !lock_out.status.success() {
            return Err(format!(
                "chroot passwd -l root failed: {}",
                String::from_utf8_lossy(&lock_out.stderr).trim()
            ));
        }
    }

    if let Some(ref ssh_key) = plan.ssh_authorized_key {
        let ssh_dir = target_dir.join("root/.ssh");
        fs::create_dir_all(&ssh_dir).map_err(|e| format!("mkdir /root/.ssh: {e}"))?;
        fs::set_permissions(&ssh_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 /root/.ssh: {e}"))?;
        let ak_path = ssh_dir.join("authorized_keys");
        fs::write(&ak_path, format!("{}\n", ssh_key.trim()))
            .map_err(|e| format!("write authorized_keys: {e}"))?;
        fs::set_permissions(&ak_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 authorized_keys: {e}"))?;
    }

    let enable_out = Command::new("chroot")
        .args([
            &target_dir.to_string_lossy(),
            "systemctl",
            "enable",
            "systemd-networkd.service",
            "systemd-resolved.service",
            "podmesh-ssh-keygen.service",
            "ssh.service",
            "qemu-guest-agent.service",
            "podmesh.service",
            "meshfs.service",
            "meshfs-s3.service",
            "pmbs.service",
            "podmesh-installerd.service",
        ])
        .output()
        .map_err(|e| format!("failed spawning chroot systemctl enable: {e}"))?;
    if !enable_out.status.success() {
        return Err(format!(
            "systemctl enable appliance services failed: {}",
            String::from_utf8_lossy(&enable_out.stderr).trim()
        ));
    }

    let initrd_out = Command::new("chroot")
        .args([
            &target_dir.to_string_lossy(),
            "update-initramfs",
            "-u",
            "-k",
            "all",
        ])
        .output()
        .map_err(|e| format!("failed spawning chroot update-initramfs: {e}"))?;
    if !initrd_out.status.success() {
        return Err(format!(
            "update-initramfs failed inside target chroot: {}",
            String::from_utf8_lossy(&initrd_out.stderr).trim()
        ));
    }

    // Locate installed kernel in /target/boot/vmlinuz-*
    let mut kvers = Vec::new();
    for ent in fs::read_dir(target_dir.join("boot"))
        .map_err(|e| format!("read /target/boot: {e}"))?
        .flatten()
    {
        let fname = ent.file_name().to_string_lossy().to_string();
        if let Some(ver) = fname.strip_prefix("vmlinuz-") {
            if target_dir.join("boot").join(format!("initrd.img-{ver}")).is_file() {
                kvers.push(ver.to_string());
            }
        }
    }
    kvers.sort();
    let kver = kvers
        .last()
        .cloned()
        .ok_or_else(|| "fail-closed: no vmlinuz-<ver> + initrd.img-<ver> found in /target/boot".to_string())?;

    let boot_grub_cfg_0 = render_boot_grub_cfg(
        &plan.hostname,
        &kver,
        &boot_uuids[0],
        &btrfs_uuid,
        redundant_raid,
    );
    write_public_file(&target_dir.join("boot/grub/grub.cfg"), boot_grub_cfg_0)?;

    // Install Legacy BIOS (i386-pc) bootloader on Disk 0 while boot_devices[0] is mounted at /target/boot
    let mut bios_installed_disks = Vec::new();
    let bios_out_0 = Command::new("chroot")
        .args([
            &target_dir.to_string_lossy(),
            "grub-install",
            "--target=i386-pc",
            "--recheck",
            &plan.disks[0],
        ])
        .output()
        .map_err(|e| format!("failed spawning grub-install i386-pc on {}: {e}", plan.disks[0]))?;
    if !bios_out_0.status.success() {
        return Err(format!(
            "grub-install --target=i386-pc failed on {}: {}",
            plan.disks[0],
            String::from_utf8_lossy(&bios_out_0.stderr).trim()
        ));
    }
    bios_installed_disks.push(plan.disks[0].clone());

    // If multi-disk RAID, stage a clean copy of primary /boot, tear down chroot mounts, and populate + grub-install each secondary disk's p2!
    let boot_cache_dir = PathBuf::from(format!("/run/podmesh/boot-cache-{}", std::process::id()));
    if plan.disks.len() > 1 {
        let _ = fs::remove_dir_all(&boot_cache_dir);
        mkdir_public_dir(&boot_cache_dir)?;
        let cp_out = Command::new("cp")
            .args([
                "-a",
                &format!("{}/.", target_dir.join("boot").display()),
                &format!("{}/", boot_cache_dir.display()),
            ])
            .output()
            .map_err(|e| format!("failed caching /boot for RAID mirror: {e}"))?;
        if !cp_out.status.success() {
            let _ = fs::remove_dir_all(&boot_cache_dir);
            return Err(format!(
                "cp -a /boot cache failed: {}",
                String::from_utf8_lossy(&cp_out.stderr).trim()
            ));
        }

        for idx in 1..plan.disks.len() {
            let sec_boot_mnt = PathBuf::from(format!(
                "/run/podmesh/mnt-secboot-{}-{idx}",
                std::process::id()
            ));
            mkdir_public_dir(&sec_boot_mnt)?;
            let m_out = Command::new("mount")
                .args(["-t", "ext4", &boot_devices[idx], &sec_boot_mnt.to_string_lossy()])
                .output()
                .map_err(|e| format!("mount secondary /boot {}: {e}", boot_devices[idx]))?;
            if !m_out.status.success() {
                let _ = fs::remove_dir(&sec_boot_mnt);
                let _ = fs::remove_dir_all(&boot_cache_dir);
                return Err(format!(
                    "mount secondary /boot {} failed: {}",
                    boot_devices[idx],
                    String::from_utf8_lossy(&m_out.stderr).trim()
                ));
            }
            let sec_res = (|| -> Result<(), String> {
                let cp2 = Command::new("cp")
                    .args([
                        "-a",
                        &format!("{}/.", boot_cache_dir.display()),
                        &format!("{}/", sec_boot_mnt.display()),
                    ])
                    .output()
                    .map_err(|e| format!("cp -a to {}: {e}", boot_devices[idx]))?;
                if !cp2.status.success() {
                    return Err(format!(
                        "mirroring /boot onto {} failed: {}",
                        boot_devices[idx],
                        String::from_utf8_lossy(&cp2.stderr).trim()
                    ));
                }
                let sec_cfg = render_boot_grub_cfg(
                    &plan.hostname,
                    &kver,
                    &boot_uuids[idx],
                    &btrfs_uuid,
                    redundant_raid,
                );
                write_public_file(&sec_boot_mnt.join("grub/grub.cfg"), sec_cfg)?;
                Ok(())
            })();
            let um_res = sync_and_umount_checked(&sec_boot_mnt);
            if let Err(e) = sec_res.and(um_res) {
                let _ = fs::remove_dir_all(&boot_cache_dir);
                return Err(e);
            }

            // Over-mount secondary boot_devices[idx] onto /target/boot inside chroot so `grub-install` embeds secondary boot_uuids[idx]!
            let over_mnt = target_dir.join("boot");
            let om_out = Command::new("mount")
                .args(["-t", "ext4", &boot_devices[idx], &over_mnt.to_string_lossy()])
                .output()
                .map_err(|e| format!("over-mount {}: {e}", boot_devices[idx]))?;
            if !om_out.status.success() {
                let _ = fs::remove_dir_all(&boot_cache_dir);
                return Err(format!(
                    "over-mount {} on /target/boot failed: {}",
                    boot_devices[idx],
                    String::from_utf8_lossy(&om_out.stderr).trim()
                ));
            }
            let bios_sec = Command::new("chroot")
                .args([
                    &target_dir.to_string_lossy(),
                    "grub-install",
                    "--target=i386-pc",
                    "--recheck",
                    &plan.disks[idx],
                ])
                .output();
            let _ = Command::new("sync").output();
            let uo = Command::new("umount")
                .arg(&over_mnt)
                .output()
                .map_err(|e| format!("umount over-mounted /target/boot: {e}"))?;
            if !uo.status.success() {
                let _ = fs::remove_dir_all(&boot_cache_dir);
                return Err(format!(
                    "failed unmounting over-mounted secondary /boot {}: {}",
                    boot_devices[idx],
                    String::from_utf8_lossy(&uo.stderr).trim()
                ));
            }
            let bios_sec = bios_sec
                .map_err(|e| format!("grub-install i386-pc on {}: {e}", plan.disks[idx]))?;
            if !bios_sec.status.success() {
                let _ = fs::remove_dir_all(&boot_cache_dir);
                return Err(format!(
                    "grub-install --target=i386-pc failed on {}: {}",
                    plan.disks[idx],
                    String::from_utf8_lossy(&bios_sec.stderr).trim()
                ));
            }
            bios_installed_disks.push(plan.disks[idx].clone());
        }
        let _ = fs::remove_dir_all(&boot_cache_dir);
    }

    // Tear down /target mounts cleanly before mirroring the signed UEFI ESP across all disks
    guard.teardown()?;

    for (idx, p1) in efi_devices.iter().enumerate() {
        let disk_boot_uuid = &boot_uuids[idx];
        let efi_chain_cfg = format!(
            "insmod part_gpt\n\
             insmod ext2\n\
             insmod search_fs_uuid\n\
             insmod search_label\n\
             search --no-floppy --fs-uuid --set=root {disk_boot_uuid}\n\
             if [ -z \"$root\" ]; then search --no-floppy --label --set=root PODMESH_BOOT; fi\n\
             set prefix=($root)/grub\n\
             configfile $prefix/grub.cfg\n"
        );
        stage_signed_esp_partition(
            p1,
            idx,
            "os",
            Some(&final_shim_bytes),
            final_mm_bytes.as_deref(),
            &final_grub_efi_bytes,
            &efi_chain_cfg,
        )?;
    }

    // Best-effort UEFI NVRAM registration when booted under UEFI with writable efivars
    if Path::new("/sys/firmware/efi/efivars").is_dir() {
        for (idx, disk) in plan.disks.iter().enumerate().rev() {
            let label = if plan.disks.len() > 1 {
                format!("PodMesh Sovereign Appliance (Disk {})", idx + 1)
            } else {
                "PodMesh Sovereign Appliance".to_string()
            };
            let _ = Command::new("efibootmgr")
                .args([
                    "-c",
                    "-d",
                    disk,
                    "-p",
                    "1",
                    "-L",
                    &label,
                    "-l",
                    "\\EFI\\debian\\shimx64.efi",
                ])
                .output();
        }
    }

    Ok(json!({
        "osDeployed": true,
        "rootfsSquashfs": squashfs_path.display().to_string(),
        "kernelVersion": kver,
        "btrfsUuid": btrfs_uuid,
        "bootUuid": boot_uuids[0],
        "bootUuids": boot_uuids,
        "efiUuid": efi_uuids[0],
        "efiUuids": efi_uuids,
        "biosBootInstalledOn": bios_installed_disks,
        "uefiSecureBootStagedOn": efi_devices,
    }))
}

/// Executes non-`--dry-run` block provisioning (and full OS deployment when `plan.install_os` is set):
/// 1. Validates all target disks via `verify_safe_target_disk` and verifies the Authenticode-signed
///    UEFI binaries (`grubx64.efi.signed` and `shimx64.efi.signed`) BEFORE any destructive disk writes.
/// 2. Writes a GPT table (`p1: PODMESH-EFI`, `p2: PODMESH-BOOT`, `p4: PODMESH-BIOS` 2 MiB ef02, `p3: PODMESH-BTRFS`) via `sfdisk`.
/// 3. Formats Partition 1 on every disk as FAT32 (`mkfs.vfat -F 32 -n PODMESH_EFI`) and installs mirrored signed EFI boot stubs.
/// 4. Formats Partition 3 as a `btrfs` pool (`mkfs.btrfs -f -L podmesh-pool`), creates all 8 canonical subvolumes,
///    and when `plan.install_os` is enabled, extracts the Debian 13 + PodMesh v2.5.3 SquashFS and installs
///    both UEFI Secure Boot and Legacy BIOS GRUB bootloaders across all disks.
pub fn provision_block_devices(plan: &InstallPlan) -> Result<Value, String> {
    let want_os = plan.install_os || plan.rootfs_squashfs.is_some();
    if plan.disks.is_empty() {
        return Err("fail-closed: installation plan contains zero target disks".into());
    }
    let mut unique_plan_disks = plan.disks.clone();
    unique_plan_disks.sort();
    unique_plan_disks.dedup();
    if unique_plan_disks.len() != plan.disks.len() {
        return Err("fail-closed: duplicate target disk paths in installation plan".into());
    }
    let min_disks = match plan.raid_profile.as_str() {
        "SINGLE" => 1,
        "RAID0" | "RAID1" => 2,
        "RAID5" => 3,
        "RAID10" | "RAID6" => 4,
        other => return Err(format!("unsupported RAID profile: {other}")),
    };
    if unique_plan_disks.len() < min_disks || (plan.raid_profile == "SINGLE" && unique_plan_disks.len() != 1) {
        return Err(format!(
            "fail-closed: RAID profile '{}' incompatible with {} target disk(s)",
            plan.raid_profile,
            unique_plan_disks.len()
        ));
    }
    let mut canonical_devs = Vec::with_capacity(plan.disks.len());
    for disk in &plan.disks {
        validate_disk_device_syntax(disk)?;
        let sym_meta = fs::symlink_metadata(disk)
            .map_err(|e| format!("fail-closed: lstat {disk} failed: {e}"))?;
        if sym_meta.file_type().is_symlink() {
            return Err(format!(
                "fail-closed: symlink device alias '{disk}' forbidden; specify canonical whole-disk /dev/* node"
            ));
        }
        verify_safe_target_disk(disk)?;
        let canon = fs::canonicalize(disk)
            .map_err(|e| format!("fail-closed: unable to canonicalize {disk}: {e}"))?;
        if canon != Path::new(disk) || canonical_devs.contains(&canon) {
            return Err(format!(
                "fail-closed: non-canonical or duplicate underlying block device '{}'",
                canon.display()
            ));
        }
        canonical_devs.push(canon);
    }
    if want_os {
        let _ = resolve_rootfs_squashfs(plan.rootfs_squashfs.as_deref())?;
    }

    verify_required_provisioning_binaries(&[
        "openssl",
        "sfdisk",
        "mkfs.vfat",
        "mkfs.ext4",
        "mkfs.btrfs",
        "btrfs",
        "mount",
        "umount",
        "chattr",
        "lsattr",
    ])?;
    if want_os {
        verify_required_provisioning_binaries(&["unsquashfs", "blkid", "chroot"])?;
    }

    let efi_src = Path::new("/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed");
    if !efi_src.is_file() {
        return Err(
            "fail-closed: signed GRUB UEFI binary '/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed' is missing"
                .to_string(),
        );
    }
    let efi_bytes = fs::read(efi_src)
        .map_err(|e| format!("fail-closed: unable to read {}: {e}", efi_src.display()))?;
    verify_signed_pe_coff_efi_binary(&efi_bytes)?;

    let shim_src = Path::new("/usr/lib/shim/shimx64.efi.signed");
    let shim_bytes_opt = if shim_src.is_file() {
        let sb = fs::read(shim_src)
            .map_err(|e| format!("fail-closed: unable to read {}: {e}", shim_src.display()))?;
        verify_signed_pe_coff_efi_binary(&sb)?;
        Some(sb)
    } else if want_os {
        return Err(
            "fail-closed: Microsoft-signed UEFI shim '/usr/lib/shim/shimx64.efi.signed' is required for Secure Boot OS installation"
                .to_string(),
        );
    } else {
        None
    };
    let mm_bytes_opt = fs::read("/usr/lib/shim/mmx64.efi.signed").ok();

    let mut all_partitions = Vec::new();
    let mut efi_devices = Vec::new();
    let mut boot_devices = Vec::new();
    let mut btrfs_devices = Vec::new();

    for (disk_idx, disk) in plan.disks.iter().enumerate() {
        let p1 = partition_path(disk, 1);
        let p2 = partition_path(disk, 2);
        let p3 = partition_path(disk, 3);
        let p4 = partition_path(disk, 4);

        let gpt_script = format!(
            "label: gpt\n{p1} : size={}M, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name=\"PODMESH-EFI\"\n{p2} : size={}M, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name=\"PODMESH-BOOT\"\n{p4} : size=2M, type=21686148-6449-6E6F-744E-656564454649, name=\"PODMESH-BIOS\"\n{p3} : type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name=\"PODMESH-BTRFS\"\n",
            plan.efi_size_mb, plan.boot_size_mb
        );

        let mut child = Command::new("sfdisk")
            .args(["--wipe", "always", "--wipe-partitions", "always", disk])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to spawn sfdisk on {disk}: {e}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(gpt_script.as_bytes())
                .map_err(|e| format!("failed writing GPT script to sfdisk stdin: {e}"))?;
        }

        let out = child
            .wait_with_output()
            .map_err(|e| format!("failed waiting for sfdisk on {disk}: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "sfdisk failed on {disk}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }

        let _ = Command::new("partprobe").arg(disk).output();
        let _ = Command::new("udevadm").args(["settle", "--timeout=5"]).output();

        let mut parts_ready = false;
        for _ in 0..40 {
            let all_exist = [&p1, &p2, &p3, &p4].iter().all(|p| {
                fs::metadata(p)
                    .map(|m| m.file_type().is_block_device())
                    .unwrap_or(false)
            });
            if all_exist {
                parts_ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        if !parts_ready {
            return Err(format!(
                "kernel partition nodes {p1}..{p4} did not appear after sfdisk on {disk}"
            ));
        }

        let vfat_out = Command::new("mkfs.vfat")
            .args(["-F", "32", "-n", "PODMESH_EFI", &p1])
            .output()
            .map_err(|e| format!("failed to execute mkfs.vfat on {p1}: {e}"))?;
        if !vfat_out.status.success() {
            return Err(format!(
                "mkfs.vfat failed on {p1}: {}",
                String::from_utf8_lossy(&vfat_out.stderr).trim()
            ));
        }

        let boot_out = Command::new("mkfs.ext4")
            .args(["-F", "-q", "-L", "PODMESH_BOOT", &p2])
            .output()
            .map_err(|e| format!("failed to execute mkfs.ext4 on {p2}: {e}"))?;
        if !boot_out.status.success() {
            return Err(format!(
                "mkfs.ext4 failed on {p2}: {}",
                String::from_utf8_lossy(&boot_out.stderr).trim()
            ));
        }

        ensure_secure_socket_dir(Path::new("/run/podmesh"))
            .map_err(|e| format!("failed to prepare /run/podmesh: {e}"))?;
        let stub_cfg = format!(
            "insmod part_gpt\ninsmod ext2\ninsmod search_label\nsearch --no-floppy --label --set=root PODMESH_BOOT\nset default=0\nset timeout=2\nmenuentry \"SHAPER OS / PodMesh ({})\" {{\n  linux /vmlinuz root=LABEL=podmesh-pool rootflags=subvol=@root rw quiet\n  initrd /initrd.img\n}}\n",
            plan.hostname
        );
        stage_signed_esp_partition(
            &p1,
            disk_idx,
            "prov",
            shim_bytes_opt.as_deref(),
            mm_bytes_opt.as_deref(),
            &efi_bytes,
            &stub_cfg,
        )?;

        all_partitions.push(json!({
            "disk": disk,
            "efi": p1,
            "efiFilesystem": "vfat-fat32",
            "efiMirroredBootloader": "/EFI/BOOT/BOOTX64.EFI",
            "boot": p2,
            "bootFilesystem": "ext4",
            "biosBoot": p4,
            "btrfs": p3,
        }));
        efi_devices.push(p1);
        boot_devices.push(p2);
        btrfs_devices.push(p3);
    }

    let mut mkfs_cmd = Command::new("mkfs.btrfs");
    mkfs_cmd.args(["-f", "-L", "podmesh-pool"]);
    if plan.raid_profile != "SINGLE" {
        if btrfs_devices.len() < min_disks {
            return Err(format!(
                "fail-closed: RAID profile '{}' requires at least {min_disks} Btrfs partitions, got {}",
                plan.raid_profile,
                btrfs_devices.len()
            ));
        }
        let profile_lower = plan.raid_profile.to_lowercase();
        mkfs_cmd.args(["-d", &profile_lower, "-m", &profile_lower]);
    }
    for dev in &btrfs_devices {
        mkfs_cmd.arg(dev);
    }
    let mkfs_out = mkfs_cmd
        .output()
        .map_err(|e| format!("failed to execute mkfs.btrfs: {e}"))?;
    if !mkfs_out.status.success() {
        return Err(format!(
            "mkfs.btrfs failed: {}",
            String::from_utf8_lossy(&mkfs_out.stderr).trim()
        ));
    }

    let mnt_dir = PathBuf::from(format!("/run/podmesh/mnt-provision-{}", std::process::id()));
    ensure_secure_socket_dir(Path::new("/run/podmesh"))
        .map_err(|e| format!("failed to prepare /run/podmesh: {e}"))?;
    fs::create_dir_all(&mnt_dir)
        .map_err(|e| format!("failed to create temporary mount dir {}: {e}", mnt_dir.display()))?;

    let mount_out = Command::new("mount")
        .args([
            "-t",
            "btrfs",
            "-o",
            "compress=zstd:3",
            &btrfs_devices[0],
            &mnt_dir.to_string_lossy(),
        ])
        .output()
        .map_err(|e| format!("failed to execute mount: {e}"))?;
    if !mount_out.status.success() {
        let _ = fs::remove_dir(&mnt_dir);
        return Err(format!(
            "failed to mount btrfs pool {}: {}",
            btrfs_devices[0],
            String::from_utf8_lossy(&mount_out.stderr).trim()
        ));
    }

    let subvol_result = (|| -> Result<(Vec<String>, Vec<String>), String> {
        let mut created = Vec::new();
        for subvol in &plan.subvolumes {
            let subvol_path = mnt_dir.join(&subvol.name);
            let create_out = Command::new("btrfs")
                .args(["subvolume", "create", &subvol_path.to_string_lossy()])
                .output()
                .map_err(|e| format!("failed to execute btrfs subvolume create: {e}"))?;
            if !create_out.status.success() {
                return Err(format!(
                    "btrfs subvolume create {} failed: {}",
                    subvol.name,
                    String::from_utf8_lossy(&create_out.stderr).trim()
                ));
            }
            if subvol.options.as_deref() == Some("nodatacow") {
                let chattr_out = Command::new("chattr")
                    .args(["+C", &subvol_path.to_string_lossy()])
                    .output()
                    .map_err(|e| {
                        format!("fail-closed: failed to execute chattr +C on {}: {e}", subvol.name)
                    })?;
                if !chattr_out.status.success() {
                    return Err(format!(
                        "fail-closed: chattr +C failed on {}: {}",
                        subvol.name,
                        String::from_utf8_lossy(&chattr_out.stderr).trim()
                    ));
                }
                let lsattr_out = Command::new("lsattr")
                    .args(["-d", &subvol_path.to_string_lossy()])
                    .output()
                    .map_err(|e| {
                        format!(
                            "fail-closed: failed to execute lsattr -d on {}: {e}",
                            subvol.name
                        )
                    })?;
                if !lsattr_out.status.success() {
                    return Err(format!(
                        "fail-closed: lsattr -d failed on {}: {}",
                        subvol.name,
                        String::from_utf8_lossy(&lsattr_out.stderr).trim()
                    ));
                }
                let lsattr_stdout = String::from_utf8_lossy(&lsattr_out.stdout);
                let attr_flags = lsattr_stdout.split_whitespace().next().unwrap_or("");
                if !attr_flags.contains('C') {
                    return Err(format!(
                        "fail-closed: nodatacow (+C) attribute not active on {} (observed lsattr flags '{attr_flags}')",
                        subvol.name
                    ));
                }
                let prop_get = Command::new("btrfs")
                    .args([
                        "property",
                        "get",
                        &subvol_path.to_string_lossy(),
                        "compression",
                    ])
                    .output()
                    .map_err(|e| {
                        format!(
                            "fail-closed: failed to execute btrfs property get compression on {}: {e}",
                            subvol.name
                        )
                    })?;
                let got_prop = String::from_utf8_lossy(&prop_get.stdout).trim().to_string();
                if !prop_get.status.success() || !got_prop.is_empty() {
                    return Err(format!(
                        "fail-closed: nodatacow subvolume {} must not carry btrfs.compression property (observed '{}')",
                        subvol.name, got_prop
                    ));
                }
            } else if !subvol.compression.is_empty() && subvol.compression != "none" {
                if subvol.compression != "zstd" {
                    return Err(format!(
                        "fail-closed: invalid per-subvolume compression property '{}' on {} (Linux 6.12 btrfs.compression selects algorithm 'zstd' while superblock mount compress=zstd:3 sets the numeric level)",
                        subvol.compression, subvol.name
                    ));
                }
                let prop_set = Command::new("btrfs")
                    .args([
                        "property",
                        "set",
                        &subvol_path.to_string_lossy(),
                        "compression",
                        &subvol.compression,
                    ])
                    .output()
                    .map_err(|e| {
                        format!(
                            "fail-closed: failed to execute btrfs property set compression={} on {}: {e}",
                            subvol.compression, subvol.name
                        )
                    })?;
                if !prop_set.status.success() {
                    return Err(format!(
                        "fail-closed: btrfs property set compression={} failed on {}: {}",
                        subvol.compression,
                        subvol.name,
                        String::from_utf8_lossy(&prop_set.stderr).trim()
                    ));
                }
                let prop_get = Command::new("btrfs")
                    .args([
                        "property",
                        "get",
                        &subvol_path.to_string_lossy(),
                        "compression",
                    ])
                    .output()
                    .map_err(|e| {
                        format!(
                            "fail-closed: failed to execute btrfs property get compression on {}: {e}",
                            subvol.name
                        )
                    })?;
                let expected_prop = format!("compression={}", subvol.compression);
                let got_prop = String::from_utf8_lossy(&prop_get.stdout).trim().to_string();
                if !prop_get.status.success() || got_prop != expected_prop {
                    return Err(format!(
                        "fail-closed: btrfs compression property mismatch on {} (expected '{}', observed '{}')",
                        subvol.name, expected_prop, got_prop
                    ));
                }
            }
            created.push(subvol.name.clone());
        }

        let list_out = Command::new("btrfs")
            .args(["subvolume", "list", &mnt_dir.to_string_lossy()])
            .output()
            .map_err(|e| format!("failed to execute btrfs subvolume list: {e}"))?;
        if !list_out.status.success() {
            return Err(format!(
                "btrfs subvolume list failed: {}",
                String::from_utf8_lossy(&list_out.stderr).trim()
            ));
        }
        let list_lines: Vec<String> = String::from_utf8_lossy(&list_out.stdout)
            .lines()
            .map(|s| s.to_string())
            .collect();
        Ok((created, list_lines))
    })();

    let _ = Command::new("sync").output();
    let umount_out = Command::new("umount")
        .arg(&mnt_dir)
        .output()
        .map_err(|e| format!("failed to execute umount on {}: {e}", mnt_dir.display()))?;
    let _ = fs::remove_dir(&mnt_dir);
    if !umount_out.status.success() {
        return Err(format!(
            "failed to unmount {}: {}",
            mnt_dir.display(),
            String::from_utf8_lossy(&umount_out.stderr).trim()
        ));
    }

    let (created_subvols, subvol_list_lines) = subvol_result?;

    let os_deployment = if want_os {
        let host_shim = shim_bytes_opt.as_deref().ok_or_else(|| {
            "fail-closed: missing verified shimx64.efi.signed for OS deployment".to_string()
        })?;
        Some(deploy_appliance_os(
            plan,
            &efi_devices,
            &boot_devices,
            &btrfs_devices,
            &efi_bytes,
            host_shim,
        )?)
    } else {
        None
    };

    Ok(json!({
        "provisioned": true,
        "partitions": all_partitions,
        "efiDevices": efi_devices,
        "bootDevices": boot_devices,
        "efiFormattedFat32": true,
        "btrfsPoolDevice": btrfs_devices[0],
        "btrfsLabel": "podmesh-pool",
        "subvolumesCreated": created_subvols,
        "btrfsSubvolumeList": subvol_list_lines,
        "osDeployment": os_deployment,
    }))
}

#[derive(Debug)]
pub struct InstallerEngine {
    pub active_plan: Option<InstallPlan>,
    pub status: String,
    pub socket_path: String,
    pub dry_run: bool,
    pub execute_block_io: bool,
}

impl Default for InstallerEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl InstallerEngine {
    pub fn new() -> Self {
        Self {
            active_plan: None,
            status: "IDLE".to_string(),
            socket_path: DEFAULT_SOCKET_PATH.to_string(),
            dry_run: false,
            execute_block_io: false,
        }
    }

    pub fn with_config(socket_path: impl Into<String>, dry_run: bool) -> Self {
        Self {
            active_plan: None,
            status: if dry_run {
                "IDLE_DRY_RUN".to_string()
            } else {
                "IDLE".to_string()
            },
            socket_path: socket_path.into(),
            dry_run,
            execute_block_io: !dry_run,
        }
    }

    pub fn scan_disks(&mut self) -> Value {
        let output = Command::new("lsblk")
            .args(["-J", "-b", "-o", "NAME,SIZE,TYPE,MODEL,TRAN,ROTA"])
            .output();
        match output {
            Ok(out) if out.status.success() => {
                if let Ok(parsed) = serde_json::from_slice::<Value>(&out.stdout) {
                    let mut disks = Vec::new();
                    if let Some(devs) = parsed.get("blockdevices").and_then(|v| v.as_array()) {
                        for dev in devs {
                            let dev_type = dev.get("type").and_then(|v| v.as_str());
                            let size_bytes = dev
                                .get("size")
                                .and_then(|v| {
                                    v.as_u64()
                                        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                                })
                                .unwrap_or(0);
                            if matches!(dev_type, Some("disk" | "loop")) && size_bytes > 0 {
                                let name = dev
                                    .get("name")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("unknown");
                                disks.push(json!({
                                    "name": name,
                                    "path": format!("/dev/{name}"),
                                    "type": dev_type.unwrap_or("disk"),
                                    "size_bytes": size_bytes,
                                    "model": dev.get("model").cloned().unwrap_or(Value::Null),
                                    "transport": dev.get("tran").cloned().unwrap_or(Value::Null),
                                    "rotational": dev.get("rota").cloned().unwrap_or(Value::Bool(false)),
                                }));
                            }
                        }
                    }
                    self.status = "DISKS_SCANNED".to_string();
                    json!({ "status": "ok", "disks": disks, "dryRun": self.dry_run })
                } else {
                    json!({ "status": "error", "message": "failed to parse lsblk JSON output" })
                }
            }
            Ok(out) => json!({
                "status": "error",
                "message": format!("lsblk exited with status {}", out.status),
            }),
            Err(e) => json!({
                "status": "error",
                "message": format!("failed to execute lsblk: {e}"),
            }),
        }
    }

    /// Step 1 (`plan`): Generates a deterministic installation plan and records `plan_hash`.
    pub fn create_plan(&mut self, mut req: InstallPlanRequest) -> Result<InstallPlan, String> {
        let plan_hash = compute_plan_hash(&req)?;
        req.disks.sort();
        req.disks.dedup();

        let plan = InstallPlan {
            disks: req.disks,
            raid_profile: req.raid_profile,
            hostname: req.hostname,
            cluster_role: req.cluster_role,
            efi_size_mb: 1024,
            boot_size_mb: 2048,
            subvolumes: vec![
                SubvolumeSpec {
                    name: "@".into(),
                    mount: "/.btrfs-toplevel".into(),
                    compression: "zstd".into(),
                    options: None,
                },
                SubvolumeSpec {
                    name: "@var".into(),
                    mount: "/var".into(),
                    compression: "zstd".into(),
                    options: None,
                },
                SubvolumeSpec {
                    name: "@meshfs".into(),
                    mount: "/meshfs".into(),
                    compression: "zstd".into(),
                    options: None,
                },
                SubvolumeSpec {
                    name: "@root".into(),
                    mount: "/".into(),
                    compression: "zstd".into(),
                    options: None,
                },
                SubvolumeSpec {
                    name: "@var_shaper".into(),
                    mount: "/var/lib/shaper".into(),
                    compression: "zstd".into(),
                    options: None,
                },
                SubvolumeSpec {
                    name: "@mariadb_hot".into(),
                    mount: "/var/lib/mysql".into(),
                    compression: "none".into(),
                    options: Some("nodatacow".into()),
                },
                SubvolumeSpec {
                    name: "@meshfs_cas".into(),
                    mount: "/var/lib/meshfs".into(),
                    compression: "zstd".into(),
                    options: None,
                },
                SubvolumeSpec {
                    name: "@pmbs_backups".into(),
                    mount: "/var/lib/pmbs".into(),
                    compression: "zstd".into(),
                    options: None,
                },
            ],
            plan_hash,
            install_os: req.install_os || req.rootfs_squashfs.is_some(),
            rootfs_squashfs: req.rootfs_squashfs,
            root_password_hash: req.root_password_hash,
            ssh_authorized_key: req.ssh_authorized_key,
            ip_cidr: req.ip_cidr,
            gateway: req.gateway,
            dns: req.dns,
        };
        self.active_plan = Some(plan.clone());
        self.status = "PLANNED".to_string();
        Ok(plan)
    }

    /// Step 2 (`apply(plan_hash)`): Enforces the two-step destructive guard before executing
    /// `install` or `format`.
    pub fn apply_destructive(
        &mut self,
        operation: &str,
        supplied_plan_hash: Option<&str>,
        req: &InstallPlanRequest,
    ) -> Result<Value, String> {
        let is_destructive = matches!(
            operation,
            "install" | "format" | "apply" | "APPLY" | "START_INSTALL" | "FORMAT_DISKS"
        );
        if !is_destructive {
            return Err(format!("unknown operation: {operation}"));
        }

        let supplied = supplied_plan_hash
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "destructive operation rejected: missing plan_hash (must call plan first)".to_string()
            })?;

        let active = self
            .active_plan
            .as_ref()
            .ok_or_else(|| {
                "destructive operation rejected: no active installation plan registered".to_string()
            })?
            .clone();

        let recomputed = compute_plan_hash(req)?;
        if !constant_time_eq(supplied, &active.plan_hash)
            || !constant_time_eq(supplied, &recomputed)
        {
            return Err(
                "destructive operation rejected: plan_hash mismatch against active plan or target config"
                    .to_string(),
            );
        }

        if !self.dry_run && self.execute_block_io {
            self.status = "PROVISIONING_BLOCK_DEVICES".to_string();
            let provisioning = provision_block_devices(&active)?;
            self.status = "PROVISIONED".to_string();
            return Ok(json!({
                "status": "ok",
                "version": VERSION,
                "operation": operation,
                "dryRun": false,
                "plan_hash": active.plan_hash,
                "disks": active.disks,
                "raid_profile": active.raid_profile,
                "destructiveGuardVerified": true,
                "provisioning": provisioning,
            }));
        }

        self.status = if self.dry_run {
            "DRY_RUN_VERIFIED".to_string()
        } else {
            "INSTALLING".to_string()
        };
        Ok(json!({
            "status": "ok",
            "version": VERSION,
            "operation": operation,
            "dryRun": self.dry_run,
            "plan_hash": active.plan_hash,
            "disks": active.disks,
            "raid_profile": active.raid_profile,
            "destructiveGuardVerified": true,
        }))
    }

    pub fn handle_json_command(&mut self, raw_line: &str) -> Value {
        let parsed: Value = match serde_json::from_str(raw_line) {
            Ok(v) => v,
            Err(e) => return json!({ "status": "error", "message": format!("invalid JSON: {e}") }),
        };
        let cmd = parsed
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        match cmd {
            "GET_STATE" | "status" => json!({
                "status": "ok",
                "version": VERSION,
                "socket": self.socket_path,
                "dryRun": self.dry_run,
                "state": self.status,
                "activePlanHash": self.active_plan.as_ref().map(|p| p.plan_hash.clone()),
            }),
            "SCAN_DISKS" | "scan_disks" => self.scan_disks(),
            "PLAN" | "PLAN_INSTALL" | "plan" => {
                let cfg = parsed.get("config").cloned().unwrap_or_else(|| json!({}));
                match serde_json::from_value::<InstallPlanRequest>(cfg) {
                    Ok(req) => match self.create_plan(req) {
                        Ok(plan) => json!({
                            "status": "ok",
                            "dryRun": self.dry_run,
                            "plan_hash": plan.plan_hash,
                            "plan": plan,
                        }),
                        Err(e) => json!({ "status": "error", "message": e }),
                    },
                    Err(e) => json!({ "status": "error", "message": format!("invalid plan config: {e}") }),
                }
            }
            "APPLY" | "START_INSTALL" | "FORMAT_DISKS" | "apply" | "install" | "format" => {
                let cfg = parsed.get("config").cloned().unwrap_or_else(|| json!({}));
                let plan_hash = parsed
                    .get("plan_hash")
                    .and_then(|v| v.as_str())
                    .or_else(|| cfg.get("plan_hash").and_then(|v| v.as_str()))
                    .map(|s| s.to_string());
                match serde_json::from_value::<InstallPlanRequest>(cfg) {
                    Ok(req) => match self.apply_destructive(cmd, plan_hash.as_deref(), &req) {
                        Ok(res) => res,
                        Err(e) => json!({ "status": "error", "message": e }),
                    },
                    Err(e) => json!({ "status": "error", "message": format!("invalid apply config: {e}") }),
                }
            }
            _ => json!({ "status": "error", "message": format!("unknown command: {cmd}") }),
        }
    }
}

/// Kernel-verified UNIX domain socket peer credentials (`SO_PEERCRED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

/// Extracts kernel-verified `SO_PEERCRED` (`pid`, `uid`, `gid`) from a connected `UnixStream`
/// using safe `rustix::net::sockopt::socket_peercred` without `unsafe` FFI blocks.
pub fn get_unix_peer_cred(stream: &UnixStream) -> io::Result<PeerCred> {
    let cred = rustix::net::sockopt::socket_peercred(stream).map_err(io::Error::from)?;
    Ok(PeerCred {
        pid: cred.pid.as_raw_nonzero().get(),
        uid: cred.uid.as_raw(),
        gid: cred.gid.as_raw(),
    })
}

/// Enforces that the connected UNIX socket peer matches `expected_uid` (`0` for root).
pub fn verify_peer_uid(stream: &UnixStream, expected_uid: u32) -> io::Result<PeerCred> {
    let cred = get_unix_peer_cred(stream)?;
    if cred.uid != expected_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "SO_PEERCRED uid={} (pid={}, gid={}) rejected: uid={} required",
                cred.uid, cred.pid, cred.gid, expected_uid
            ),
        ));
    }
    Ok(cred)
}

pub fn handle_stream(stream: UnixStream, engine: &mut InstallerEngine) -> io::Result<()> {
    handle_stream_with_expected_uid(stream, engine, 0)
}

pub fn handle_stream_with_expected_uid(
    mut stream: UnixStream,
    engine: &mut InstallerEngine,
    expected_uid: u32,
) -> io::Result<()> {
    if let Err(err) = verify_peer_uid(&stream, expected_uid) {
        let err_json = json!({
            "status": "error",
            "message": err.to_string(),
        });
        let mut out = serde_json::to_vec(&err_json)?;
        out.push(b'\n');
        let _ = stream.write_all(&out);
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Both);
        return Err(err);
    }

    let reader_stream = stream.try_clone()?;
    let mut reader = BufReader::new(reader_stream);
    let mut line = String::new();
    while reader.read_line(&mut line)? > 0 {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            let resp = engine.handle_json_command(trimmed);
            let mut out = serde_json::to_vec(&resp)?;
            out.push(b'\n');
            stream.write_all(&out)?;
            stream.flush()?;
        }
        line.clear();
    }
    Ok(())
}

/// Handles a single accepted UNIX domain socket connection with kernel `SO_PEERCRED` (`expected_uid`)
/// verified strictly before reading any request bytes, locking `engine` only per JSON command.
pub fn handle_shared_stream(
    mut stream: UnixStream,
    engine: &std::sync::Arc<std::sync::Mutex<InstallerEngine>>,
    expected_uid: u32,
) -> io::Result<()> {
    if let Err(err) = verify_peer_uid(&stream, expected_uid) {
        let err_json = json!({
            "status": "error",
            "message": err.to_string(),
        });
        let mut out = serde_json::to_vec(&err_json)?;
        out.push(b'\n');
        let _ = stream.write_all(&out);
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Both);
        return Err(err);
    }

    let reader_stream = stream.try_clone()?;
    let mut reader = BufReader::new(reader_stream);
    let mut line = String::new();
    while reader.read_line(&mut line)? > 0 {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            let resp = match engine.lock() {
                Ok(mut guard) => guard.handle_json_command(trimmed),
                Err(_) => json!({ "status": "error", "message": "installer engine lock poisoned" }),
            };
            let mut out = serde_json::to_vec(&resp)?;
            out.push(b'\n');
            stream.write_all(&out)?;
            stream.flush()?;
        }
        line.clear();
    }
    Ok(())
}

pub fn verify_required_provisioning_binaries_in_dirs(
    bins: &[&str],
    search_dirs: &[PathBuf],
) -> Result<(), String> {
    for bin in bins {
        let mut found = false;
        for dir in search_dirs {
            let cand = dir.join(bin);
            if let Ok(meta) = fs::metadata(&cand) {
                if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                    found = true;
                    break;
                }
            }
        }
        if !found {
            return Err(format!(
                "fail-closed: required provisioning binary '{bin}' not found or not executable before disk partitioning"
            ));
        }
    }
    Ok(())
}

pub fn verify_required_provisioning_binaries(bins: &[&str]) -> Result<(), String> {
    let dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    if dirs.is_empty() {
        return Err(
            "fail-closed: PATH environment variable is empty or unset before disk partitioning"
                .to_string(),
        );
    }
    verify_required_provisioning_binaries_in_dirs(bins, &dirs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_default_socket_path_enforces_run_podmesh_and_rejects_tmp_squatting() {
        assert_eq!(DEFAULT_SOCKET_PATH, "/run/podmesh/installer.sock");
        assert!(validate_socket_path(Path::new(DEFAULT_SOCKET_PATH)).is_ok());

        // Must reject /tmp and /var/tmp socket squatting paths
        assert!(validate_socket_path(Path::new("/tmp/podmesh-installer.sock")).is_err());
        assert!(validate_socket_path(Path::new("/tmp/installer.sock")).is_err());
        assert!(validate_socket_path(Path::new("/var/tmp/installer.sock")).is_err());
        assert!(validate_socket_path(Path::new("/run/podmesh/../tmp/installer.sock")).is_err());
    }

    #[test]
    fn test_secure_socket_dir_and_0600_listener_permissions() {
        let pid = std::process::id();
        let uid = rustix::process::geteuid().as_raw();
        let mut candidates = Vec::new();
        if uid == 0 {
            candidates.push(PathBuf::from(format!("/run/podmesh-test-{pid}")));
        }
        let run_user_dir = PathBuf::from(format!("/run/user/{uid}"));
        if run_user_dir.is_dir() {
            candidates.push(run_user_dir.join(format!("podmesh-test-{pid}")));
        }
        let env_tmp = std::env::temp_dir().join(format!("podmesh-test-{pid}"));
        if validate_socket_path(&env_tmp.join("installer.sock")).is_ok() {
            candidates.push(env_tmp);
        }
        candidates.push(PathBuf::from(format!("/dev/shm/podmesh-test-{pid}")));

        let mut selected_base: Option<PathBuf> = None;
        for cand in candidates {
            if validate_socket_path(&cand.join("installer.sock")).is_err() {
                continue;
            }
            let _ = fs::remove_dir_all(&cand);
            if fs::create_dir_all(&cand).is_ok() {
                let _ = fs::remove_dir_all(&cand);
                selected_base = Some(cand);
                break;
            }
        }
        let base = selected_base
            .expect("must find a writable non-/tmp runtime directory (/run, /run/user/<uid>, or /dev/shm)");
        let sock_path = base.join("installer.sock");

        // 1. Fresh parent creation (`0700`) + socket bind (`0600`):
        let listener = bind_secure_socket(&sock_path).unwrap();
        let dir_mode = fs::symlink_metadata(&base).unwrap().permissions().mode() & 0o777;
        let sock_mode = fs::symlink_metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(sock_mode, 0o600);
        drop(listener);

        // 2. Existing parent directory (`0700`) + stale non-symlink socket replacement (`0600`):
        let listener_rebound = bind_secure_socket(&sock_path).unwrap();
        let dir_mode_rebound = fs::symlink_metadata(&base).unwrap().permissions().mode() & 0o777;
        let sock_mode_rebound =
            fs::symlink_metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode_rebound, 0o700);
        assert_eq!(sock_mode_rebound, 0o600);
        drop(listener_rebound);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_two_step_plan_apply_destructive_guard_rejects_unconfirmed_install_and_format() {
        let mut engine = InstallerEngine::new();
        let req = InstallPlanRequest {
            disks: vec!["/dev/vda".into(), "/dev/vdb".into()],
            raid_profile: "RAID1".into(),
            hostname: "podmesh-node-01".into(),
            cluster_role: "AUTONOMOUS".into(),
            ..Default::default()
        };

        // 1. Attempting destructive install or format BEFORE calling plan must fail
        assert!(engine.apply_destructive("install", None, &req).is_err());
        assert!(engine
            .apply_destructive("format", Some("blake3:0000"), &req)
            .is_err());

        // 2. Step 1: Generate deterministic plan and verify LAW-2 + LAW-3 Linux 6.12 compression specs
        let plan = engine.create_plan(req.clone()).unwrap();
        assert!(plan.plan_hash.starts_with("blake3:"));
        assert_eq!(plan.efi_size_mb, 1024);
        assert_eq!(plan.boot_size_mb, 2048);
        assert_eq!(plan.subvolumes.len(), 8);
        for sub in &plan.subvolumes {
            if sub.name == "@mariadb_hot" {
                assert_eq!(sub.compression, "none");
                assert_eq!(sub.options.as_deref(), Some("nodatacow"));
            } else {
                assert_eq!(sub.compression, "zstd");
                assert_eq!(sub.options, None);
            }
        }

        // 3. Attempting destructive install WITHOUT plan_hash or with wrong plan_hash must fail
        assert!(engine.apply_destructive("install", None, &req).is_err());
        assert!(engine
            .apply_destructive("install", Some("blake3:wrong"), &req)
            .is_err());

        // 4. Step 2: Applying with exact plan_hash succeeds
        let outcome = engine
            .apply_destructive("install", Some(&plan.plan_hash), &req)
            .unwrap();
        assert_eq!(outcome["status"], "ok");
        assert_eq!(outcome["destructiveGuardVerified"], true);
        assert_eq!(outcome["plan_hash"], plan.plan_hash);
    }

    #[test]
    fn test_plan_hash_invalidated_when_disks_or_raid_profile_mutated() {
        let mut engine = InstallerEngine::new();
        let req = InstallPlanRequest {
            disks: vec!["/dev/nvme0n1".into(), "/dev/nvme1n1".into()],
            raid_profile: "RAID1".into(),
            hostname: "podmesh-node-01".into(),
            cluster_role: "AUTONOMOUS".into(),
            ..Default::default()
        };
        let plan = engine.create_plan(req.clone()).unwrap();

        let mut mutated_disks = req.clone();
        mutated_disks.disks.push("/dev/nvme2n1".into());
        assert!(engine
            .apply_destructive("format", Some(&plan.plan_hash), &mutated_disks)
            .is_err());

        let mut mutated_raid = req.clone();
        mutated_raid.raid_profile = "RAID0".into();
        assert!(engine
            .apply_destructive("install", Some(&plan.plan_hash), &mutated_raid)
            .is_err());

        // Mutating OS deployment / credentials after plan MUST also invalidate plan_hash!
        let mut mutated_os = req.clone();
        mutated_os.install_os = true;
        assert!(engine
            .apply_destructive("install", Some(&plan.plan_hash), &mutated_os)
            .is_err());

        // Hostname, password hash, SSH key, and SquashFS path sanitization checks
        assert!(validate_hostname("podmesh-node-01").is_ok());
        assert!(validate_hostname("-bad").is_err());
        assert!(validate_hostname("bad;rm -rf /").is_err());
        assert!(validate_rootfs_squashfs_path("/run/live/medium/live/filesystem.squashfs").is_ok());
        assert!(validate_rootfs_squashfs_path("/tmp/evil.squashfs").is_err());
        assert!(validate_rootfs_squashfs_path("/run/live/../tmp/evil.squashfs").is_err());
        assert!(validate_password_hash("$6$rounds=4096$saltsalt$hashvalue").is_ok());
        assert!(validate_password_hash("$6$bad:colon").is_err());
        assert!(validate_ssh_public_key("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest op@shaper").is_ok());
        assert!(validate_ssh_public_key("ssh-ed25519 AAAA\ncommand=\"evil\" ssh-ed25519 BBBB").is_err());
    }

    #[test]
    fn test_json_ipc_plan_and_apply_protocol() {
        let mut engine = InstallerEngine::new();
        let unconfirmed = engine.handle_json_command(
            r#"{"command":"START_INSTALL","config":{"disks":["/dev/vda"],"raid_profile":"SINGLE"}}"#,
        );
        assert_eq!(unconfirmed["status"], "error");

        let plan_resp = engine.handle_json_command(
            r#"{"command":"PLAN","config":{"disks":["/dev/vda","/dev/vdb"],"raid_profile":"RAID1"}}"#,
        );
        assert_eq!(plan_resp["status"], "ok");
        let plan_hash = plan_resp["plan_hash"].as_str().unwrap().to_string();

        let apply_cmd = serde_json::json!({
            "command": "START_INSTALL",
            "plan_hash": plan_hash,
            "config": {
                "disks": ["/dev/vda", "/dev/vdb"],
                "raid_profile": "RAID1"
            }
        });
        let apply_resp = engine.handle_json_command(&apply_cmd.to_string());
        assert_eq!(apply_resp["status"], "ok");
        assert_eq!(apply_resp["destructiveGuardVerified"], true);
    }

    #[test]
    fn test_so_peercred_uid_verification_accepts_authorized_and_rejects_unauthorized_peer() {
        let (mut client, server) = UnixStream::pair().expect("UnixStream::pair must succeed");
        let current_uid = rustix::process::geteuid().as_raw();

        // 1. Authorized peer (expected_uid == current_uid) succeeds:
        let cred = verify_peer_uid(&server, current_uid).expect("SO_PEERCRED must match current UID");
        assert_eq!(cred.uid, current_uid);
        assert_eq!(cred.pid, std::process::id() as i32);

        // 2. Unauthorized peer (expected_uid != current_uid) is rejected with PermissionDenied:
        let wrong_uid = current_uid.wrapping_add(1000);
        let err = verify_peer_uid(&server, wrong_uid).expect_err("mismatched UID must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // 3. handle_stream_with_expected_uid immediately rejects unauthorized peer and writes JSON error:
        let mut engine = InstallerEngine::new();
        client
            .write_all(b"{\"command\":\"GET_STATE\"}\n")
            .unwrap();
        let stream_err = handle_stream_with_expected_uid(server, &mut engine, wrong_uid)
            .expect_err("handle_stream must reject unauthorized peer UID");
        assert_eq!(stream_err.kind(), io::ErrorKind::PermissionDenied);

        let mut reader = BufReader::new(client);
        let mut err_line = String::new();
        reader.read_line(&mut err_line).unwrap();
        let parsed: Value = serde_json::from_str(&err_line).unwrap();
        assert_eq!(parsed["status"], "error");
        assert!(parsed["message"].as_str().unwrap().contains("SO_PEERCRED"));
    }

    #[test]
    fn test_suffixed_socket_validation_and_dry_run_shared_stream() {
        assert!(validate_socket_path(Path::new("/run/podmesh/installer-v252-test.sock")).is_ok());
        assert!(validate_socket_path(Path::new("/tmp/installer-v252-test.sock")).is_err());
        assert!(validate_socket_path(Path::new("/run/podmesh/other.sock")).is_err());

        let (mut client, server) = UnixStream::pair().unwrap();
        let current_uid = rustix::process::geteuid().as_raw();
        let shared = std::sync::Arc::new(std::sync::Mutex::new(InstallerEngine::with_config(
            "/run/podmesh/installer-v252-test.sock",
            true,
        )));
        let shared_server = std::sync::Arc::clone(&shared);
        let handle = std::thread::spawn(move || {
            handle_shared_stream(server, &shared_server, current_uid).unwrap();
        });

        client
            .write_all(b"{\"command\":\"plan\",\"config\":{\"disks\":[\"/dev/vda\"],\"raid_profile\":\"SINGLE\"}}\n")
            .unwrap();
        let mut reader = BufReader::new(client.try_clone().unwrap());
        let mut plan_line = String::new();
        reader.read_line(&mut plan_line).unwrap();
        let plan_json: Value = serde_json::from_str(&plan_line).unwrap();
        assert_eq!(plan_json["status"], "ok");
        assert_eq!(plan_json["dryRun"], true);
        let hash = plan_json["plan_hash"].as_str().unwrap().to_string();

        let apply_msg = serde_json::json!({
            "command": "apply",
            "plan_hash": hash,
            "config": { "disks": ["/dev/vda"], "raid_profile": "SINGLE" }
        });
        client
            .write_all(format!("{apply_msg}\n").as_bytes())
            .unwrap();
        let mut apply_line = String::new();
        reader.read_line(&mut apply_line).unwrap();
        let apply_json: Value = serde_json::from_str(&apply_line).unwrap();
        assert_eq!(apply_json["status"], "ok");
        assert_eq!(apply_json["dryRun"], true);
        assert_eq!(apply_json["destructiveGuardVerified"], true);

        drop(reader);
        drop(client);
        handle.join().unwrap();
    }

    #[test]
    fn test_partition_path_and_safe_target_disk_guards() {
        assert_eq!(partition_path("/dev/loop0", 1), "/dev/loop0p1");
        assert_eq!(partition_path("/dev/loop12", 3), "/dev/loop12p3");
        assert_eq!(partition_path("/dev/nvme0n1", 3), "/dev/nvme0n1p3");
        assert_eq!(partition_path("/dev/sda", 1), "/dev/sda1");
        assert_eq!(partition_path("/dev/vda", 3), "/dev/vda3");

        // Non-block or invalid device paths must be rejected
        assert!(verify_safe_target_disk("/tmp/not-a-dev").is_err());
        assert!(verify_safe_target_disk("/dev/../etc/passwd").is_err());
        assert!(verify_safe_target_disk("/dev/null").is_err());
    }

    #[test]
    fn test_mountinfo_major_minor_and_sysfs_rejects_dev_root_and_slaves() {
        let tmp = std::env::temp_dir().join(format!(
            "podmesh-installer-sysfs-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let sda_dir = tmp.join("devices/pci0000:00/block/sda");
        let sda1_dir = sda_dir.join("sda1");
        let dm0_dir = tmp.join("devices/virtual/block/dm-0");
        let sdb_dir = tmp.join("devices/pci0000:00/block/sdb");
        fs::create_dir_all(&sda1_dir).unwrap();
        fs::create_dir_all(dm0_dir.join("slaves")).unwrap();
        fs::create_dir_all(&sdb_dir).unwrap();
        fs::write(sda_dir.join("dev"), "8:0\n").unwrap();
        fs::write(sda1_dir.join("dev"), "8:1\n").unwrap();
        fs::write(dm0_dir.join("dev"), "253:0\n").unwrap();
        fs::write(sdb_dir.join("dev"), "8:16\n").unwrap();

        let class_block = tmp.join("class/block");
        let dev_block = tmp.join("dev/block");
        fs::create_dir_all(&class_block).unwrap();
        fs::create_dir_all(&dev_block).unwrap();

        std::os::unix::fs::symlink(&sda_dir, class_block.join("sda")).unwrap();
        std::os::unix::fs::symlink(&sda1_dir, class_block.join("sda1")).unwrap();
        std::os::unix::fs::symlink(&dm0_dir, class_block.join("dm-0")).unwrap();
        std::os::unix::fs::symlink(&sdb_dir, class_block.join("sdb")).unwrap();
        std::os::unix::fs::symlink(&sda1_dir, dm0_dir.join("slaves/sda1")).unwrap();

        std::os::unix::fs::symlink(&sda_dir, dev_block.join("8:0")).unwrap();
        std::os::unix::fs::symlink(&sda1_dir, dev_block.join("8:1")).unwrap();
        std::os::unix::fs::symlink(&dm0_dir, dev_block.join("253:0")).unwrap();
        std::os::unix::fs::symlink(&sdb_dir, dev_block.join("8:16")).unwrap();

        // 1. Active ext4 root reported as absent `/dev/root` backed by 8:1 (`sda1`) MUST reject `/dev/sda`!
        let mountinfo_dev_root = "29 1 8:1 / / rw,relatime shared:1 - ext4 /dev/root rw\n";
        assert!(verify_mountinfo_and_sysfs_against_target(
            "/dev/sda",
            "/dev/sda",
            "sda",
            mountinfo_dev_root,
            &tmp
        )
        .is_err());

        // 2. Active mount on dm-0 (253:0) whose sysfs `slaves/sda1` points to `sda1` MUST reject `/dev/sda`!
        let mountinfo_dm = "30 1 253:0 / / rw,relatime shared:1 - ext4 /dev/mapper/vg0-root rw\n";
        assert!(verify_mountinfo_and_sysfs_against_target(
            "/dev/sda",
            "/dev/sda",
            "sda",
            mountinfo_dm,
            &tmp
        )
        .is_err());

        // 3. Unrelated unused disk `/dev/sdb` (8:16) succeeds when only `/dev/sda` (8:1 / 253:0) is mounted.
        assert!(verify_mountinfo_and_sysfs_against_target(
            "/dev/sdb",
            "/dev/sdb",
            "sdb",
            mountinfo_dev_root,
            &tmp
        )
        .is_ok());

        // 4. Unresolvable block major:minor (e.g. 259:99 missing from /sys/dev/block) MUST fail closed!
        let mountinfo_unresolved = "31 1 259:99 / / rw,relatime shared:1 - ext4 /dev/root rw\n";
        assert!(verify_mountinfo_and_sysfs_against_target(
            "/dev/sdb",
            "/dev/sdb",
            "sdb",
            mountinfo_unresolved,
            &tmp
        )
        .is_err());

        // 5. Active ZFS or unknown `major == 0` pooled filesystem (`0:35 - zfs rpool/ROOT/pve-1`) MUST fail closed!
        let mountinfo_zfs = "32 1 0:35 / / rw,relatime shared:1 - zfs rpool/ROOT/pve-1 rw,xattr,posixacl\n";
        assert!(verify_mountinfo_and_sysfs_against_target(
            "/dev/sdb",
            "/dev/sdb",
            "sdb",
            mountinfo_zfs,
            &tmp
        )
        .is_err());

        // 6. Active Btrfs (`0:42 - btrfs /dev/root`) without verifiable `/sys/fs/btrfs` member devices MUST fail closed,
        // and when `/sys/fs/btrfs/<uuid>/devices/sda1` is populated, `/dev/sda` is rejected while disjoint `/dev/sdb` is allowed!
        let mountinfo_btrfs = "33 1 0:42 / / rw,relatime shared:1 - btrfs /dev/root rw,space_cache=v2\n";
        assert!(verify_mountinfo_and_sysfs_against_target(
            "/dev/sdb",
            "/dev/sdb",
            "sdb",
            mountinfo_btrfs,
            &tmp
        )
        .is_err());
        let btrfs_devs = tmp.join("fs/btrfs/11111111-2222-3333-4444-555555555555/devices");
        fs::create_dir_all(&btrfs_devs).unwrap();
        std::os::unix::fs::symlink(&sda1_dir, btrfs_devs.join("sda1")).unwrap();
        assert!(verify_mountinfo_and_sysfs_against_target(
            "/dev/sda",
            "/dev/sda",
            "sda",
            mountinfo_btrfs,
            &tmp
        )
        .is_err());
        assert!(verify_mountinfo_and_sysfs_against_target(
            "/dev/sdb",
            "/dev/sdb",
            "sdb",
            mountinfo_btrfs,
            &tmp
        )
        .is_ok());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_verify_signed_pe_coff_efi_binary_enforces_authenticode_certificate_table() {
        let mut pe = vec![0u8; 512];
        pe[0..2].copy_from_slice(b"MZ");
        let pe_off: u32 = 0x80;
        pe[0x3c..0x40].copy_from_slice(&pe_off.to_le_bytes());
        let p = pe_off as usize;
        pe[p..p + 4].copy_from_slice(b"PE\0\0");
        pe[p + 4..p + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        let opt = p + 24;
        pe[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes());
        pe[opt + 68..opt + 70].copy_from_slice(&10u16.to_le_bytes());

        // 1. Unsigned PE32+ EFI binary (cert_off=0, cert_size=0) must be rejected:
        assert!(verify_signed_pe_coff_efi_binary(&pe).is_err());

        // 2. PE32+ EFI binary with valid WIN_CERTIFICATE header (wRevision=0x0200, wCertificateType=0x0002)
        //    but an all-zero certificate body MUST be rejected!
        let mut pe_zero_cert = pe.clone();
        pe_zero_cert.resize(512 + 128, 0);
        let zero_cert_off: u32 = 512;
        let zero_cert_size: u32 = 128;
        pe_zero_cert[opt + 144..opt + 148].copy_from_slice(&zero_cert_off.to_le_bytes());
        pe_zero_cert[opt + 148..opt + 152].copy_from_slice(&zero_cert_size.to_le_bytes());
        let zc = zero_cert_off as usize;
        pe_zero_cert[zc..zc + 4].copy_from_slice(&zero_cert_size.to_le_bytes());
        pe_zero_cert[zc + 4..zc + 6].copy_from_slice(&0x0200u16.to_le_bytes());
        pe_zero_cert[zc + 6..zc + 8].copy_from_slice(&0x0002u16.to_le_bytes());
        assert!(verify_signed_pe_coff_efi_binary(&pe_zero_cert).is_err());

        // 3. Verify a real Authenticode-signed PE32+ EFI binary (/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed)
        //    and assert that 1-bit PE tampering or 1-bit RSA signature tampering fails closed!
        let signed_grub = Path::new("/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed");
        assert!(
            signed_grub.is_file(),
            "signed GRUB UEFI binary /usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed must be present"
        );
        let grub_bytes = fs::read(signed_grub).unwrap();
        let (c_off, c_size) = verify_signed_pe_coff_efi_binary(&grub_bytes).unwrap();
        assert!(c_off > 0 && c_size > 64);

        // Tampering 1 bit in the PE image body must fail Authenticode SHA-256 verification:
        let mut tampered_pe = grub_bytes.clone();
        tampered_pe[0x200] ^= 0x01;
        assert!(verify_signed_pe_coff_efi_binary(&tampered_pe).is_err());

        // Tampering 1 bit in the trailing RSA encryptedDigest signature must fail openssl dgst verification:
        let mut tampered_sig = grub_bytes.clone();
        let last_sig_byte = tampered_sig.len() - 16;
        tampered_sig[last_sig_byte] ^= 0xff;
        assert!(verify_signed_pe_coff_efi_binary(&tampered_sig).is_err());

        // Appending trailing bytes after the WIN_CERTIFICATE table must be rejected:
        let mut trailing_bytes = grub_bytes;
        trailing_bytes.push(0x90);
        assert!(verify_signed_pe_coff_efi_binary(&trailing_bytes).is_err());
    }

    #[test]
    fn test_raid_disk_counts_credential_guards_and_grub_degraded_rendering() {
        let mut engine = InstallerEngine::new();

        // 1. RAID1 with 1 disk or duplicate disk must fail BEFORE any disk I/O
        let bad_raid1 = InstallPlanRequest {
            disks: vec!["/dev/vda".into(), "/dev/vda".into()],
            raid_profile: "RAID1".into(),
            ..Default::default()
        };
        assert!(engine.create_plan(bad_raid1).is_err());

        // 2. SINGLE with 2 distinct disks must fail
        let bad_single = InstallPlanRequest {
            disks: vec!["/dev/vda".into(), "/dev/vdb".into()],
            raid_profile: "SINGLE".into(),
            ..Default::default()
        };
        assert!(engine.create_plan(bad_single).is_err());

        // 3. OS installation without password hash or SSH key must fail closed
        let no_creds_os = InstallPlanRequest {
            disks: vec!["/dev/vda".into()],
            raid_profile: "SINGLE".into(),
            install_os: true,
            ..Default::default()
        };
        assert!(engine.create_plan(no_creds_os).is_err());

        // 4. Valid OS installation plan commits credentials + static IPv4 into BLAKE3 plan_hash
        let valid_os = InstallPlanRequest {
            disks: vec!["/dev/vda".into(), "/dev/vdb".into()],
            raid_profile: "RAID1".into(),
            hostname: "podmesh-ha-01".into(),
            install_os: true,
            root_password_hash: Some("$6$rounds=4096$saltsalt$hashA".into()),
            ip_cidr: Some("198.51.100.20/24".into()),
            gateway: Some("198.51.100.1".into()),
            dns: Some("1.1.1.1".into()),
            ..Default::default()
        };
        let plan = engine.create_plan(valid_os.clone()).unwrap();

        let mut mutated_pw = valid_os.clone();
        mutated_pw.root_password_hash = Some("$6$rounds=4096$saltsalt$hashB".into());
        assert!(engine
            .apply_destructive("START_INSTALL", Some(&plan.plan_hash), &mutated_pw)
            .is_err());

        let mut mutated_ip = valid_os.clone();
        mutated_ip.ip_cidr = Some("198.51.100.21/24".into());
        assert!(engine
            .apply_destructive("START_INSTALL", Some(&plan.plan_hash), &mutated_ip)
            .is_err());

        // 5. Partition/disk syntax rejects partitions, symlinks, and shell metacharacters, while accepting /dev/xvd* in both PLAN and APPLY prefix guard
        assert!(validate_disk_device_syntax("/dev/vda").is_ok());
        assert!(validate_disk_device_syntax("/dev/xvda").is_ok());
        assert!(validate_disk_device_syntax("/dev/nvme0n1").is_ok());
        assert!(validate_disk_device_syntax("/dev/loop0").is_ok());
        assert!(validate_disk_device_syntax("/dev/vda1").is_err());
        assert!(validate_disk_device_syntax("/dev/nvme0n1p1").is_err());
        assert!(validate_disk_device_syntax("/dev/disk/by-id/scsi-0QEMU").is_err());
        assert!(validate_disk_device_syntax("/dev/sda;id").is_err());
        assert!(validate_raid_profile_disk_cardinality("RAID5", 2).is_err());
        assert!(validate_raid_profile_disk_cardinality("RAID6", 3).is_err());
        assert!(validate_raid_profile_disk_cardinality("RAID10", 3).is_err());
        assert!(validate_raid_profile_disk_cardinality("RAID10", 4).is_ok());
        let xvda_err = verify_safe_target_disk("/dev/xvdazz_nonexistent").unwrap_err();
        assert!(
            !xvda_err.contains("unsupported block device family"),
            "expected /dev/xvd* to pass prefix allowlist in verify_safe_target_disk, got: {xvda_err}"
        );

        // 6. GRUB rendering includes `,degraded` for redundant RAID and omits it for SINGLE
        let cfg_raid1 = render_boot_grub_cfg("n1", "6.12.0-amd64", "uuid-boot", "uuid-btrfs", true);
        assert!(cfg_raid1.contains("rootflags=subvol=@root,degraded"));
        assert!(cfg_raid1.contains("if serial --unit=0 --speed=115200; then"));
        let cfg_single = render_boot_grub_cfg("n1", "6.12.0-amd64", "uuid-boot", "uuid-btrfs", false);
        assert!(cfg_single.contains("rootflags=subvol=@root "));
    }

    #[test]
    fn test_verify_required_provisioning_binaries_rejects_missing_formatter() {
        let tmp = std::env::temp_dir().join(format!("podmesh-bins-wt-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let sfdisk_stub = tmp.join("sfdisk");
        fs::write(&sfdisk_stub, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&sfdisk_stub, fs::Permissions::from_mode(0o755)).unwrap();

        assert!(verify_required_provisioning_binaries_in_dirs(
            &["sfdisk"],
            std::slice::from_ref(&tmp)
        )
        .is_ok());
        assert!(verify_required_provisioning_binaries_in_dirs(
            &["sfdisk", "mkfs.vfat"],
            std::slice::from_ref(&tmp)
        )
        .is_err());

        let _ = fs::remove_dir_all(&tmp);
    }
}
