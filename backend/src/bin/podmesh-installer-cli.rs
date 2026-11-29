#![forbid(unsafe_code)]
//! Safe-Rust AF_UNIX JSON IPC Client (`podmesh-installer-cli` v2.5.3)
//!
//! Connects to `/run/podmesh/installer.sock` (or `--socket` / `PODMESH_INSTALLER_SOCKET` /
//! `PODMESH_INSTALLER_SOCK`), sends a single newline-delimited JSON command payload, and
//! prints the daemon's JSON response line.

use podmesh_installerd::{validate_socket_path, DEFAULT_SOCKET_PATH, VERSION};
use std::env;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

fn print_usage() {
    eprintln!(
        "Usage: podmesh-installer-cli [--socket <path>] [--version] [--help] [JSON_COMMAND]\n\
         \n\
         Options:\n  \
         --socket <path>   AF_UNIX socket path (default: {DEFAULT_SOCKET_PATH})\n  \
         -V, --version     Print version and exit\n  \
         -h, --help        Print this help message"
    );
}

fn main() -> ExitCode {
    let mut socket_path = env::var("PODMESH_INSTALLER_SOCKET")
        .or_else(|_| env::var("PODMESH_INSTALLER_SOCK"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH));
    let mut payload: Option<String> = None;

    let args: Vec<String> = env::args().skip(1).collect();
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-V" | "--version" => {
                println!("podmesh-installer-cli {VERSION}");
                return ExitCode::SUCCESS;
            }
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            "--socket" => {
                let Some(val) = args.get(idx + 1) else {
                    eprintln!("error: --socket requires an argument");
                    return ExitCode::from(2);
                };
                socket_path = PathBuf::from(val);
                idx += 2;
            }
            arg if arg.starts_with("--socket=") => {
                socket_path = PathBuf::from(arg.trim_start_matches("--socket="));
                idx += 1;
            }
            other if payload.is_none() => {
                payload = Some(other.to_string());
                idx += 1;
            }
            other => {
                eprintln!("error: unexpected extra argument '{other}'");
                print_usage();
                return ExitCode::from(2);
            }
        }
    }

    if let Err(err) = validate_socket_path(&socket_path) {
        eprintln!("error: invalid socket path '{}': {err}", socket_path.display());
        return ExitCode::from(2);
    }

    let req_line = payload.unwrap_or_else(|| "{\"command\":\"status\"}".to_string());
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
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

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
