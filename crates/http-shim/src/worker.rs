//! Runs one scan in a process of its own.
//!
//! Every scan has a limit on its memory, its time and the size of its answer,
//! well above what a real package needs. A scan that goes over one is answered
//! as an error, which the suite reports as a failed scan. The package never
//! passes as scanned, and other scans go on.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{ExitCode, Stdio};
use std::time::Duration;

use serde_json::value::RawValue;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::routes::scan_package;

/// First argument that makes this program run one scan instead of the server.
pub const WORKER_ARG: &str = "scan-worker";
/// Below the 30 s after which the suite stops waiting (`scan_timeout_ms`).
const SCAN_TIMEOUT: Duration = Duration::from_secs(28);
/// Address space of one scan. The largest package the suite takes (16 MB of
/// text) needs up to 160 MB.
#[cfg(target_os = "linux")]
const MAX_MEMORY_BYTES: libc::rlim_t = 192 * 1024 * 1024;
/// Size of one answer. Real ones stay under 100 KB.
const MAX_ANSWER_BYTES: usize = 8 * 1024 * 1024;

/// Hands the package to a new process and returns its answer as JSON.
pub async fn scan(exe: &Path, req: Box<RawValue>) -> Result<Vec<u8>, String> {
    let mut child = Command::new(exe)
        .arg(WORKER_ARG)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("cannot start: {e}"))?;
    let stdin = child.stdin.take();
    let feed = async move {
        if let Some(mut stdin) = stdin {
            // A worker that ended early shows in its exit status.
            let _ = stdin.write_all(req.get().as_bytes()).await;
        }
    };
    let run = async { tokio::join!(feed, child.wait_with_output()).1 };
    // Dropping `run` at the deadline, or when the caller hangs up, ends the worker.
    match tokio::time::timeout(SCAN_TIMEOUT, run).await {
        Err(_) => Err("out of time".to_string()),
        Ok(Err(e)) => Err(e.to_string()),
        Ok(Ok(out)) if out.status.success() => Ok(out.stdout),
        Ok(Ok(out)) => Err(format!("worker ended with {}", out.status)),
    }
}

/// The worker: reads a package from stdin and writes the answer to stdout.
pub fn run() -> ExitCode {
    match answer() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("http-shim worker: {e}");
            ExitCode::FAILURE
        }
    }
}

fn answer() -> Result<(), String> {
    limit_memory()?;
    let mut input = Vec::new();
    std::io::stdin()
        .read_to_end(&mut input)
        .map_err(|e| e.to_string())?;
    let body = scan_package(input)?;
    // Never cut: a part of an answer could hide findings.
    if body.len() > MAX_ANSWER_BYTES {
        return Err("the answer is too big".to_string());
    }
    let mut stdout = std::io::stdout();
    stdout
        .write_all(&body)
        .and_then(|()| stdout.flush())
        .map_err(|e| e.to_string())
}

/// Past the limit an allocation fails, which ends this process.
#[cfg(target_os = "linux")]
fn limit_memory() -> Result<(), String> {
    let limit = libc::rlimit {
        rlim_cur: MAX_MEMORY_BYTES,
        rlim_max: MAX_MEMORY_BYTES,
    };
    // SAFETY: setrlimit only reads the struct it is given.
    if unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(())
}

/// Other systems (a developer's own machine) may refuse such a limit.
#[cfg(not(target_os = "linux"))]
fn limit_memory() -> Result<(), String> {
    Ok(())
}
