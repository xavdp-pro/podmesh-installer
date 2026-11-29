#![forbid(unsafe_code)]
//! Pure Safe Rust Bare-Metal Appliance Installer Daemon (`podmesh-installerd` v2.5.3)
//!
//! Enforces (`#![forbid(unsafe_code)]`):
//! - Configurable Unix Domain Socket (`--socket /run/podmesh/installer.sock`, `0700` dir, `0600` socket)
//! - Kernel `SO_PEERCRED` (`uid == 0`) verification via safe `rustix` BEFORE reading bytes
//! - Two-step `plan -> apply(plan_hash)` BLAKE3 destructive guard (`SCAN_DISKS` / `PLAN` / `APPLY`)
//! - Safe `signal_hook` `SIGINT` / `SIGTERM` shutdown with clean socket unlink
//!
//! Execution Scope (`v2.5.3`):
//! `podmesh-installerd` enforces hardened AF_UNIX IPC security and the
//! `SCAN_DISKS` / `PLAN` / `APPLY` state guard; when started without `--dry-run`,
//! `APPLY` executes real GPT partitioning (`sfdisk`) and Btrfs pool + subvolume
//! provisioning (`mkfs.btrfs`, `btrfs subvolume create`) on verified unmounted block devices.

use podmesh_installerd::{
    bind_secure_socket, handle_shared_stream, InstallerEngine, DEFAULT_SOCKET_PATH, VERSION,
};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

fn install_signal_handlers(shutdown: &Arc<AtomicBool>) -> std::io::Result<()> {
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(shutdown))?;
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(shutdown))?;
    Ok(())
}

fn print_usage() {
    eprintln!(
        "Usage: podmesh-installerd [--socket <path>] [--dry-run] [--version] [--help]\n\
         \n\
         Options:\n  \
         --socket <path>   AF_UNIX socket path (default: {DEFAULT_SOCKET_PATH}, or PODMESH_INSTALLER_SOCK)\n  \
         --dry-run         Safe qualification mode: enforces SO_PEERCRED & BLAKE3 plan_hash without touching disks\n  \
         -V, --version     Print version and exit\n  \
         -h, --help        Print this help message\n\
         \n\
         Note: v2.5.3 enforces AF_UNIX IPC security + SCAN_DISKS/PLAN/APPLY state guard;\n\
               without --dry-run, APPLY executes real GPT partitioning and Btrfs subvolume provisioning."
    );
}

fn parse_args() -> Result<(PathBuf, bool), ExitCode> {
    let mut socket_path = env::var("PODMESH_INSTALLER_SOCK")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH));
    let mut dry_run = false;

    let args: Vec<String> = env::args().skip(1).collect();
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-V" | "--version" => {
                println!("podmesh-installerd {VERSION}");
                return Err(ExitCode::SUCCESS);
            }
            "-h" | "--help" => {
                print_usage();
                return Err(ExitCode::SUCCESS);
            }
            "--dry-run" => {
                dry_run = true;
                idx += 1;
            }
            "--socket" => {
                let Some(val) = args.get(idx + 1) else {
                    eprintln!("error: --socket requires an argument");
                    print_usage();
                    return Err(ExitCode::from(2));
                };
                socket_path = PathBuf::from(val);
                idx += 2;
            }
            arg if arg.starts_with("--socket=") => {
                let val = arg.trim_start_matches("--socket=");
                socket_path = PathBuf::from(val);
                idx += 1;
            }
            other => {
                eprintln!("error: unknown option '{other}'");
                print_usage();
                return Err(ExitCode::from(2));
            }
        }
    }

    Ok((socket_path, dry_run))
}

fn cleanup_socket(socket_path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(socket_path) {
        if !meta.file_type().is_symlink() {
            let _ = fs::remove_file(socket_path);
        }
    }
}

fn main() -> ExitCode {
    let (socket_path, dry_run) = match parse_args() {
        Ok(cfg) => cfg,
        Err(code) => return code,
    };

    let shutdown = Arc::new(AtomicBool::new(false));
    if let Err(err) = install_signal_handlers(&shutdown) {
        eprintln!("fatal: failed to install SIGINT/SIGTERM handlers: {err}");
        return ExitCode::FAILURE;
    }

    let listener = match bind_secure_socket(&socket_path) {
        Ok(l) => l,
        Err(err) => {
            eprintln!(
                "fatal: failed to bind secure installer socket '{}': {err}",
                socket_path.display()
            );
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = listener.set_nonblocking(true) {
        eprintln!("fatal: failed to configure nonblocking listener: {err}");
        cleanup_socket(&socket_path);
        return ExitCode::FAILURE;
    }

    let engine = Arc::new(Mutex::new(InstallerEngine::with_config(
        socket_path.display().to_string(),
        dry_run,
    )));

    println!(
        "[podmesh-installerd v{VERSION}] listening on {} (dir=0700, sock=0600, so_peercred_uid=0, dry_run={dry_run})",
        socket_path.display()
    );

    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _addr)) => {
                let _ = stream.set_nonblocking(false);
                let shared_engine = Arc::clone(&engine);
                thread::spawn(move || {
                    if let Err(err) = handle_shared_stream(stream, &shared_engine, 0) {
                        eprintln!("[podmesh-installerd] rejected or closed peer stream: {err}");
                    }
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                eprintln!("[podmesh-installerd] accept error: {err}");
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    cleanup_socket(&socket_path);
    println!(
        "[podmesh-installerd v{VERSION}] stopped cleanly ({})",
        socket_path.display()
    );
    ExitCode::SUCCESS
}
