//! Localhost HTTP shim exposing `vettd-skill-scanner` to the scanner suite.
//!
//! Endpoints (`routes.rs`): `GET /health` and `POST /scan`. The listen port
//! comes from the `VETTD_SHIM_PORT` env var (default 8788), matching the
//! cisco shim's `CISCO_SHIM_PORT` precedent — port/bind settings belong to
//! the shim process; the suite's TOML config holds the URL its adapter dials.
//!
//! The bind address defaults to loopback (the shim is a sidecar, not meant to
//! be externally reachable) but can be overridden via `VETTD_SHIM_BIND` —
//! e.g. `0.0.0.0` when the shim runs in its own container and is reached over
//! a Docker Compose network instead of localhost (see vettd-scanner-suite#12).
//!
//! Each scan runs in a process of its own (`worker.rs`), so a package that needs
//! too much memory or time fails alone.
//!
//! This crate lives outside the scanner library to preserve that crate's
//! zero-I/O guarantee.

mod routes;
mod worker;

use std::net::SocketAddr;
use std::process::ExitCode;

const DEFAULT_BIND_ADDR: &str = "127.0.0.1";
const BIND_ENV: &str = "VETTD_SHIM_BIND";
const DEFAULT_PORT: u16 = 8788;
const PORT_ENV: &str = "VETTD_SHIM_PORT";

fn main() -> ExitCode {
    // Before the async runtime, whose threads would count toward the worker's limit.
    if std::env::args().nth(1).as_deref() == Some(worker::WORKER_ARG) {
        return worker::run();
    }
    serve()
}

#[tokio::main]
async fn serve() -> ExitCode {
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => {
            eprintln!("http-shim: cannot find its own program: {e}");
            return ExitCode::FAILURE;
        }
    };

    let port = match std::env::var(PORT_ENV) {
        Ok(raw) => match raw.parse::<u16>() {
            Ok(port) => port,
            Err(_) => {
                eprintln!("http-shim: invalid {PORT_ENV} value: {raw:?}");
                return ExitCode::FAILURE;
            }
        },
        Err(_) => DEFAULT_PORT,
    };

    let bind_addr = std::env::var(BIND_ENV).unwrap_or_else(|_| DEFAULT_BIND_ADDR.to_string());

    let addr: SocketAddr = match format!("{bind_addr}:{port}").parse() {
        Ok(addr) => addr,
        Err(e) => {
            eprintln!("http-shim: invalid bind address: {e}");
            return ExitCode::FAILURE;
        }
    };
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("http-shim: failed to bind {addr}: {e}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!("http-shim: listening on http://{addr}");

    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    if let Err(e) = axum::serve(listener, routes::router(Some(exe)))
        .with_graceful_shutdown(shutdown)
        .await
    {
        eprintln!("http-shim: server error: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
