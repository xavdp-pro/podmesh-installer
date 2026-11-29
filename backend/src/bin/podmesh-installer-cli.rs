#![forbid(unsafe_code)]
//! Safe-Rust AF_UNIX JSON IPC Client & Console Appliance Wizard (`podmesh-installer-cli` v2.5.3)
//!
//! Connects to `/run/podmesh/installer.sock` (or `--socket` / `PODMESH_INSTALLER_SOCKET` /
//! `PODMESH_INSTALLER_SOCK`) using the single declared Unix-socket contract (`1 Organelle = 1 Socket`):
//! - Raw JSON mode: `podmesh-installer-cli '{"command":"SCAN_DISKS"}'`
//! - Headless two-step install: `podmesh-installer-cli auto-install --disk /dev/vda --confirm-wipe ...`
//! - Interactive console wizard: `podmesh-installer-cli tui` (used on tty1/ttyS0 of the Live Installer ISO)

use podmesh_installerd::{validate_socket_path, DEFAULT_SOCKET_PATH, VERSION};
use serde_json::{json, Value};
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

fn print_usage() {
    eprintln!(
        "Usage:\n  \
         podmesh-installer-cli [--socket <path>] [JSON_COMMAND]\n  \
         podmesh-installer-cli [--socket <path>] tui\n  \
         podmesh-installer-cli [--socket <path>] auto-install --disk <dev> [--disk <dev2>] \\\n    \
           [--raid SINGLE|RAID1|RAID10] [--hostname <name>] [--rootfs-squashfs <path>] \\\n    \
           [--password-hash-file <path> | --password-hash-stdin | --password-hash <$6$...>] \\\n    \
           [--ssh-key <pubkey>] [--ip-cidr <a.b.c.d/prefix> [--gateway <a.b.c.d>] [--dns <a.b.c.d>]] \\\n    \
           --confirm-wipe\n\
         \n\
         Options:\n  \
         --socket <path>   AF_UNIX socket path (default: {DEFAULT_SOCKET_PATH})\n  \
         -V, --version     Print version and exit\n  \
         -h, --help        Print this help message"
    );
}

fn send_ipc(socket_path: &Path, payload: &Value) -> Result<Value, String> {
    validate_socket_path(socket_path).map_err(|e| format!("invalid socket path: {e}"))?;
    let mut stream = UnixStream::connect(socket_path)
        .map_err(|e| format!("failed connecting to {}: {e}", socket_path.display()))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(1800)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let mut raw = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    raw.push(b'\n');
    stream
        .write_all(&raw)
        .map_err(|e| format!("failed writing IPC request: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("failed flushing IPC request: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line).map_err(|e| {
        format!(
            "failed reading IPC response ({e}); daemon state may still be in progress — query GET_STATE on {} before retrying",
            socket_path.display()
        )
    })?;
    if n == 0 {
        return Err("empty EOF response from podmesh-installerd".into());
    }
    serde_json::from_str(&line).map_err(|e| format!("invalid JSON from daemon: {e}"))
}

fn verify_real_os_install_complete(resp: &Value) -> Result<(), String> {
    if resp.get("status").and_then(|v| v.as_str()) != Some("ok") {
        let msg = resp
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown daemon error");
        return Err(format!("daemon returned error: {msg}"));
    }
    if resp.get("dryRun").and_then(|v| v.as_bool()) != Some(false) {
        return Err(
            "fail-closed: podmesh-installerd is running in --dry-run mode; zero bytes were written to disk"
                .into(),
        );
    }
    let prov = resp.get("provisioning").ok_or_else(|| {
        "fail-closed: response missing provisioning receipt (block I/O was not executed)".to_string()
    })?;
    if prov.get("provisioned").and_then(|v| v.as_bool()) != Some(true) {
        return Err("fail-closed: provisioning.provisioned is not true".into());
    }
    let os_dep = prov.get("osDeployment").ok_or_else(|| {
        "fail-closed: response missing provisioning.osDeployment receipt".to_string()
    })?;
    if os_dep.get("osDeployed").and_then(|v| v.as_bool()) != Some(true) {
        return Err("fail-closed: provisioning.osDeployment.osDeployed is not true".into());
    }
    Ok(())
}

fn detect_live_medium_disk() -> Option<String> {
    let out = Command::new("findmnt")
        .args(["-n", "-o", "SOURCE", "/run/live/medium"])
        .output()
        .ok()?;
    let src = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !src.starts_with("/dev/") {
        return None;
    }
    if let Ok(pk_out) = Command::new("lsblk").args(["-no", "PKNAME", &src]).output() {
        let pk = String::from_utf8_lossy(&pk_out.stdout)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if !pk.is_empty() {
            return Some(format!("/dev/{pk}"));
        }
    }
    Some(src)
}

fn hash_plaintext_password(pw: &str) -> Result<String, String> {
    let mut child = Command::new("openssl")
        .args(["passwd", "-6", "-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed spawning openssl passwd: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(pw.as_bytes())
            .map_err(|e| format!("failed writing password to openssl: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for openssl passwd: {e}"))?;
    let hash = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || !hash.starts_with("$6$") {
        return Err(format!(
            "openssl passwd -6 failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(hash)
}

fn prompt_line(prompt: &str) -> io::Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    Ok(buf.trim().to_string())
}

fn prompt_password(prompt: &str) -> io::Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let _ = Command::new("stty").arg("-echo").status();
    let mut buf = String::new();
    let res = io::stdin().read_line(&mut buf);
    let _ = Command::new("stty").arg("echo").status();
    println!();
    res?;
    Ok(buf.trim_end_matches(&['\r', '\n'][..]).to_string())
}

fn run_auto_install(socket_path: &Path, args: &[String]) -> ExitCode {
    let mut disks: Vec<String> = Vec::new();
    let mut raid = None::<String>;
    let mut hostname = "podmesh-node-01".to_string();
    let mut cluster_role = "AUTONOMOUS".to_string();
    let mut rootfs_squashfs = None::<String>;
    let mut password_hash = None::<String>;
    let mut ssh_key = None::<String>;
    let mut ip_cidr = None::<String>;
    let mut gateway = None::<String>;
    let mut dns = None::<String>;
    let mut confirm_wipe = false;

    if let Ok(pwh_file) = env::var("PODMESH_PWHASH_FILE") {
        if !pwh_file.trim().is_empty() {
            match fs::read_to_string(pwh_file.trim()) {
                Ok(s) => password_hash = Some(s.trim().to_string()),
                Err(e) => {
                    eprintln!("error: failed reading PODMESH_PWHASH_FILE '{pwh_file}': {e}");
                    return ExitCode::from(2);
                }
            }
        }
    }

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--disk" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --disk requires a block device path");
                    return ExitCode::from(2);
                };
                disks.push(v.clone());
                i += 2;
            }
            "--raid" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --raid requires a profile");
                    return ExitCode::from(2);
                };
                raid = Some(v.to_uppercase());
                i += 2;
            }
            "--hostname" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --hostname requires a value");
                    return ExitCode::from(2);
                };
                hostname = v.clone();
                i += 2;
            }
            "--role" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --role requires a value");
                    return ExitCode::from(2);
                };
                cluster_role = v.clone();
                i += 2;
            }
            "--rootfs-squashfs" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --rootfs-squashfs requires a path");
                    return ExitCode::from(2);
                };
                rootfs_squashfs = Some(v.clone());
                i += 2;
            }
            "--password-hash-file" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --password-hash-file requires a file path");
                    return ExitCode::from(2);
                };
                match fs::read_to_string(v) {
                    Ok(s) => password_hash = Some(s.trim().to_string()),
                    Err(e) => {
                        eprintln!("error: failed reading password hash file '{v}': {e}");
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            "--password-hash-stdin" => {
                let mut s = String::new();
                if let Err(e) = io::stdin().read_line(&mut s) {
                    eprintln!("error: failed reading password hash from stdin: {e}");
                    return ExitCode::from(2);
                }
                password_hash = Some(s.trim().to_string());
                i += 1;
            }
            "--password-hash" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --password-hash requires a crypt(3) hash");
                    return ExitCode::from(2);
                };
                password_hash = Some(v.clone());
                i += 2;
            }
            "--ssh-key" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --ssh-key requires a public key");
                    return ExitCode::from(2);
                };
                ssh_key = Some(v.clone());
                i += 2;
            }
            "--ip-cidr" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --ip-cidr requires a.b.c.d/prefix");
                    return ExitCode::from(2);
                };
                ip_cidr = Some(v.clone());
                i += 2;
            }
            "--gateway" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --gateway requires an IPv4 address");
                    return ExitCode::from(2);
                };
                gateway = Some(v.clone());
                i += 2;
            }
            "--dns" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --dns requires an IPv4 address");
                    return ExitCode::from(2);
                };
                dns = Some(v.clone());
                i += 2;
            }
            "--confirm-wipe" => {
                confirm_wipe = true;
                i += 1;
            }
            other => {
                eprintln!("error: unknown auto-install option '{other}'");
                return ExitCode::from(2);
            }
        }
    }

    if !confirm_wipe {
        eprintln!("error: destructive auto-install requires explicit --confirm-wipe flag");
        return ExitCode::from(2);
    }
    disks.sort();
    disks.dedup();
    if disks.is_empty() {
        eprintln!("error: at least one --disk <device> is required");
        return ExitCode::from(2);
    }
    if password_hash.is_none() && ssh_key.is_none() {
        eprintln!("error: auto-install requires at least --password-hash-file / --password-hash-stdin / --password-hash or --ssh-key");
        return ExitCode::from(2);
    }
    let raid_profile = raid.unwrap_or_else(|| {
        if disks.len() >= 2 {
            "RAID1".to_string()
        } else {
            "SINGLE".to_string()
        }
    });

    let mut cfg = json!({
        "disks": disks,
        "raid_profile": raid_profile,
        "hostname": hostname,
        "cluster_role": cluster_role,
        "install_os": true,
    });
    if let Some(sq) = rootfs_squashfs {
        cfg["rootfs_squashfs"] = json!(sq);
    }
    if let Some(pw) = password_hash {
        cfg["root_password_hash"] = json!(pw);
    }
    if let Some(sk) = ssh_key {
        cfg["ssh_authorized_key"] = json!(sk);
    }
    if let Some(cidr) = ip_cidr {
        cfg["ip_cidr"] = json!(cidr);
    }
    if let Some(gw) = gateway {
        cfg["gateway"] = json!(gw);
    }
    if let Some(d) = dns {
        cfg["dns"] = json!(d);
    }

    let plan_resp = match send_ipc(socket_path, &json!({ "command": "PLAN", "config": cfg.clone() })) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error during PLAN: {e}");
            return ExitCode::FAILURE;
        }
    };
    if plan_resp.get("status").and_then(|v| v.as_str()) != Some("ok") {
        println!("{}", serde_json::to_string_pretty(&plan_resp).unwrap_or_default());
        return ExitCode::FAILURE;
    }
    let Some(plan_hash) = plan_resp.get("plan_hash").and_then(|v| v.as_str()) else {
        eprintln!("error: missing plan_hash in PLAN response");
        return ExitCode::FAILURE;
    };

    let apply_resp = match send_ipc(
        socket_path,
        &json!({
            "command": "START_INSTALL",
            "plan_hash": plan_hash,
            "config": cfg,
        }),
    ) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error during START_INSTALL: {e}");
            return ExitCode::FAILURE;
        }
    };

    // Mask root_password_hash before printing receipt to console/logs
    let mut redacted = apply_resp.clone();
    if let Some(obj) = redacted.get_mut("plan").and_then(|v| v.as_object_mut()) {
        obj.remove("root_password_hash");
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&redacted).unwrap_or_default()
    );
    match verify_real_os_install_complete(&apply_resp) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_tui(socket_path: &Path) -> ExitCode {
    println!();
    println!("==========================================================================");
    println!("  PODMESH & MESHFS SOVEREIGN APPLIANCE INSTALLER v{VERSION} (DEBIAN 13)");
    println!("  8 Canonical Btrfs Subvolumes · UEFI Secure Boot + BIOS · BLAKE3 CAS");
    println!("==========================================================================");
    println!();

    let scan = match send_ipc(socket_path, &json!({ "command": "SCAN_DISKS" })) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: Cannot reach podmesh-installerd on {}: {e}", socket_path.display());
            return ExitCode::FAILURE;
        }
    };

    let live_disk = detect_live_medium_disk();
    let mut eligible = Vec::new();
    if let Some(arr) = scan.get("disks").and_then(|v| v.as_array()) {
        for d in arr {
            let dtype = d.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let path = d.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let size = d.get("size_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
            let is_live = live_disk
                .as_deref()
                .map(|ld| path == ld || ld.starts_with(path))
                .unwrap_or(false);
            if dtype == "disk"
                && !path.starts_with("/dev/sr")
                && !is_live
                && size >= 6 * 1024 * 1024 * 1024
            {
                eligible.push(d.clone());
            }
        }
    }

    if eligible.is_empty() {
        eprintln!("No eligible writable target disks (>= 6 GiB) detected.");
        eprintln!("Attach a virtual or physical disk and re-run `podmesh-installer-cli tui`.");
        return ExitCode::FAILURE;
    }

    println!("Detected target block devices:");
    for (idx, d) in eligible.iter().enumerate() {
        let path = d.get("path").and_then(|v| v.as_str()).unwrap_or("?");
        let size_gb = d.get("size_bytes").and_then(|v| v.as_u64()).unwrap_or(0) / (1024 * 1024 * 1024);
        let model = d.get("model").and_then(|v| v.as_str()).unwrap_or("Virtual/Block Disk");
        println!("  [{}] {:<14} {:>5} GiB   ({})", idx + 1, path, size_gb, model.trim());
    }
    println!();

    let sel_raw = match prompt_line("Select disk numbers separated by comma (or 'shell' for rescue shell) [default: 1]: ") {
        Ok(s) => s,
        Err(_) => return ExitCode::FAILURE,
    };
    if sel_raw.eq_ignore_ascii_case("shell") {
        let _ = Command::new("/bin/bash").arg("-l").status();
        return ExitCode::SUCCESS;
    }
    let mut chosen_disks = Vec::new();
    if sel_raw.is_empty() {
        if let Some(p) = eligible[0].get("path").and_then(|v| v.as_str()) {
            chosen_disks.push(p.to_string());
        }
    } else {
        for tok in sel_raw.split(',') {
            if let Ok(n) = tok.trim().parse::<usize>() {
                if n >= 1 && n <= eligible.len() {
                    if let Some(p) = eligible[n - 1].get("path").and_then(|v| v.as_str()) {
                        chosen_disks.push(p.to_string());
                    }
                }
            }
        }
    }
    chosen_disks.sort();
    chosen_disks.dedup();
    if chosen_disks.is_empty() {
        eprintln!("Invalid disk selection.");
        return ExitCode::FAILURE;
    }

    let default_raid = if chosen_disks.len() >= 2 { "RAID1" } else { "SINGLE" };
    let raid_in = prompt_line(&format!("Btrfs RAID profile [default: {default_raid}]: "))
        .unwrap_or_default();
    let raid_profile = if raid_in.is_empty() {
        default_raid.to_string()
    } else {
        raid_in.to_uppercase()
    };

    let host_in = prompt_line("Appliance hostname [default: podmesh-node-01]: ").unwrap_or_default();
    let hostname = if host_in.is_empty() {
        "podmesh-node-01".to_string()
    } else {
        host_in
    };

    let ip_in = prompt_line("Network IPv4 CIDR (e.g. 198.51.100.50/24, or press Enter for DHCP): ")
        .unwrap_or_default();
    let (gw_in, dns_in) = if !ip_in.is_empty() {
        let g = prompt_line("Default IPv4 Gateway (e.g. 198.51.100.1, or Enter to skip): ")
            .unwrap_or_default();
        let d = prompt_line("DNS Server IPv4 [default: 1.1.1.1]: ").unwrap_or_default();
        (g, d)
    } else {
        (String::new(), String::new())
    };

    let pw1 = prompt_password("Set root password (min 6 chars): ").unwrap_or_default();
    if pw1.len() < 6 {
        eprintln!("Password must be at least 6 characters.");
        return ExitCode::FAILURE;
    }
    let pw2 = prompt_password("Confirm root password: ").unwrap_or_default();
    if pw1 != pw2 {
        eprintln!("Passwords do not match.");
        return ExitCode::FAILURE;
    }
    let pw_hash = match hash_plaintext_password(&pw1) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Failed hashing password: {e}");
            return ExitCode::FAILURE;
        }
    };

    let ssh_in = prompt_line("Optional root SSH public key (ssh-ed25519 ..., Enter to skip): ")
        .unwrap_or_default();

    let mut cfg = json!({
        "disks": chosen_disks,
        "raid_profile": raid_profile,
        "hostname": hostname,
        "cluster_role": "AUTONOMOUS",
        "install_os": true,
        "root_password_hash": pw_hash,
    });
    if !ssh_in.is_empty() {
        cfg["ssh_authorized_key"] = json!(ssh_in);
    }
    if !ip_in.is_empty() {
        cfg["ip_cidr"] = json!(ip_in);
        if !gw_in.is_empty() {
            cfg["gateway"] = json!(gw_in);
        }
        if !dns_in.is_empty() {
            cfg["dns"] = json!(dns_in);
        }
    }

    let plan_resp = match send_ipc(socket_path, &json!({ "command": "PLAN", "config": cfg.clone() })) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("PLAN failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    if plan_resp.get("status").and_then(|v| v.as_str()) != Some("ok") {
        eprintln!("PLAN rejected: {}", plan_resp);
        return ExitCode::FAILURE;
    }
    let plan_hash = plan_resp
        .get("plan_hash")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    println!();
    println!("--------------------------------------------------------------------------");
    println!("  READY TO PROVISION & INSTALL DEBIAN 13 + PODMESH v{VERSION}");
    println!("  Target Disks : {:?}", cfg["disks"]);
    println!("  RAID Profile : {}", cfg["raid_profile"]);
    println!("  Hostname     : {}", cfg["hostname"]);
    println!(
        "  Networking   : {}",
        cfg.get("ip_cidr").and_then(|v| v.as_str()).unwrap_or("DHCP + IPv6 RA")
    );
    println!("  BLAKE3 Guard : {plan_hash}");
    println!("--------------------------------------------------------------------------");
    let confirm = prompt_line("Type INSTALL in uppercase to format target disk(s) and install: ")
        .unwrap_or_default();
    if confirm != "INSTALL" {
        println!("Installation cancelled — zero bytes written to disk.");
        return ExitCode::FAILURE;
    }

    println!("\n[1/3] Partitioning GPT (EFI + /boot + BIOS + Btrfs) & creating 8 subvolumes...");
    println!("[2/3] Extracting Debian 13 + PodMesh/MeshFS/PMBS v{VERSION} SquashFS...");
    println!("[3/3] Generating initramfs & installing UEFI Secure Boot + Legacy BIOS bootloaders...");

    let apply_resp = match send_ipc(
        socket_path,
        &json!({
            "command": "START_INSTALL",
            "plan_hash": plan_hash,
            "config": cfg,
        }),
    ) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("INSTALL failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = verify_real_os_install_complete(&apply_resp) {
        eprintln!("Installation failed: {err}");
        eprintln!("Daemon response: {apply_resp}");
        return ExitCode::FAILURE;
    }

    println!();
    println!("==========================================================================");
    println!("  INSTALLATION COMPLETE! Eject the ISO media and reboot into PodMesh.");
    println!("==========================================================================");
    let action = prompt_line("Press Enter to power off cleanly (or type 'shell' to inspect): ")
        .unwrap_or_default();
    if action == "shell" {
        let _ = Command::new("/bin/bash").arg("-l").status();
    } else {
        let _ = Command::new("systemctl").arg("poweroff").status();
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let mut socket_path = env::var("PODMESH_INSTALLER_SOCKET")
        .or_else(|_| env::var("PODMESH_INSTALLER_SOCK"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH));

    let raw_args: Vec<String> = env::args().skip(1).collect();
    let mut rest: Vec<String> = Vec::new();
    let mut idx = 0;
    while idx < raw_args.len() {
        match raw_args[idx].as_str() {
            "-V" | "--version" if rest.is_empty() => {
                println!("podmesh-installer-cli {VERSION}");
                return ExitCode::SUCCESS;
            }
            "-h" | "--help" if rest.is_empty() => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            "--socket" if rest.is_empty() => {
                let Some(val) = raw_args.get(idx + 1) else {
                    eprintln!("error: --socket requires an argument");
                    return ExitCode::from(2);
                };
                socket_path = PathBuf::from(val);
                idx += 2;
            }
            arg if arg.starts_with("--socket=") && rest.is_empty() => {
                socket_path = PathBuf::from(arg.trim_start_matches("--socket="));
                idx += 1;
            }
            _ => {
                rest.extend_from_slice(&raw_args[idx..]);
                break;
            }
        }
    }

    if let Err(err) = validate_socket_path(&socket_path) {
        eprintln!("error: invalid socket path '{}': {err}", socket_path.display());
        return ExitCode::from(2);
    }

    match rest.first().map(|s| s.as_str()) {
        Some("tui") => return run_tui(&socket_path),
        Some("auto-install") => return run_auto_install(&socket_path, &rest[1..]),
        _ => {}
    }

    if rest.len() > 1 {
        eprintln!("error: unexpected extra argument '{}'", rest[1]);
        print_usage();
        return ExitCode::from(2);
    }

    let req_line = rest
        .into_iter()
        .next()
        .unwrap_or_else(|| "{\"command\":\"status\"}".to_string());

    let mut stream = match UnixStream::connect(&socket_path) {
        Ok(s) => s,
        Err(err) => {
            eprintln!(
                "error: failed to connect to '{}': {err}",
                socket_path.display()
            );
            return ExitCode::FAILURE;
        }
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(1800)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    if let Err(err) = stream.write_all(format!("{}\n", req_line.trim()).as_bytes()) {
        eprintln!("error: failed writing request: {err}");
        return ExitCode::FAILURE;
    }
    let _ = stream.flush();

    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    match reader.read_line(&mut resp_line) {
        Ok(0) => {
            eprintln!("error: empty EOF response from installer daemon");
            ExitCode::FAILURE
        }
        Ok(_) => {
            print!("{resp_line}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: failed reading response: {err}");
            ExitCode::FAILURE
        }
    }
}
