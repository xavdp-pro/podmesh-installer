#![forbid(unsafe_code)]
//! PodMesh Bare-Metal Installer Daemon Binary Entrypoint (`podmesh-installerd` v2.5.3)

use podmesh_installerd::{
    bind_secure_socket, handle_stream, InstallerEngine, DEFAULT_SOCKET_PATH, VERSION,
};
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("podmesh-installerd {VERSION}");
        return ExitCode::SUCCESS;
    }

    let socket_path = std::env::var("PODMESH_INSTALLER_SOCK")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_SOCKET_PATH));

    let listener = match bind_secure_socket(&socket_path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "{{\"status\":\"error\",\"version\":\"{VERSION}\",\"error\":\"failed to bind secure installer socket {}: {}\"}}",
                socket_path.display(),
                e
            );
            return ExitCode::FAILURE;
        }
    };

    println!(
        "{{\"status\":\"listening\",\"version\":\"{VERSION}\",\"socket\":\"{}\"}}",
        socket_path.display()
    );

    let mut engine = InstallerEngine::new();
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                if let Err(e) = handle_stream(stream, &mut engine) {
                    eprintln!("IPC client error: {e}");
                }
            }
            Err(e) => {
                eprintln!("Socket accept error: {e}");
            }
        }
    }

    ExitCode::SUCCESS
}
