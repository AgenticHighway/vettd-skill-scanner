//! Runs the real program: a package that goes over a limit fails alone.
//! Linux only, like the memory limit.
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, ChildStderr, Command, Stdio};

struct Shim {
    process: Child,
    // Kept open: a worker that can't write its error ends in another way.
    log: BufReader<ChildStderr>,
    address: String,
}

impl Shim {
    fn start() -> Self {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("free port")
            .port();
        let mut process = Command::new(env!("CARGO_BIN_EXE_http-shim"))
            .env("VETTD_SHIM_PORT", port.to_string())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start");
        let mut line = String::new();
        let mut log = BufReader::new(process.stderr.take().expect("stderr"));
        log.read_line(&mut line).expect("ready line");
        assert!(line.contains("listening"), "{line}");
        Self {
            process,
            log,
            address: format!("127.0.0.1:{port}"),
        }
    }

    fn scan(&self, skill_md: &str) -> (u16, String) {
        self.post(serde_json::json!({
            "textFiles": {"SKILL.md": skill_md},
            "allPaths": ["SKILL.md"],
        }))
    }

    fn post(&self, body: serde_json::Value) -> (u16, String) {
        let body = body.to_string();
        let mut stream = TcpStream::connect(&self.address).expect("connect");
        write!(
            stream,
            "POST /scan HTTP/1.1\r\nhost: shim\r\nconnection: close\r\n\
             content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .expect("send");
        let mut answer = String::new();
        stream.read_to_string(&mut answer).expect("answer");
        let status = answer[9..12].parse().expect("status");
        (status, answer)
    }
}

impl Drop for Shim {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

#[test]
fn a_package_that_needs_too_much_memory_fails_alone() {
    let shim = Shim::start();
    // Read twice, this alone is more than one scan may hold.
    let huge = "x".repeat(90 * 1024 * 1024);
    let (status, answer) = shim.scan(&huge);
    assert_eq!(status, 500);
    assert!(
        answer.contains("scan failed: worker ended with signal"),
        "{answer}"
    );
    assert!(!answer.contains("findings"), "{answer}");

    let (status, answer) = shim.scan("---\nname: a\ndescription: b\n---\n# A\n");
    assert_eq!(status, 200);
    assert!(answer.contains("\"hasSkillMd\":true"), "{answer}");
}

// The worker's own error must reach the caller as one, never as an empty scan.
#[test]
fn a_package_the_worker_cannot_read_is_an_error() {
    let (status, answer) = Shim::start().post(serde_json::json!({"textFiles": {}}));
    assert_eq!(status, 500);
    assert!(
        answer.contains("worker ended with exit status: 1\""),
        "{answer}"
    );
}

#[test]
fn an_answer_that_is_too_big_is_an_error_and_not_cut() {
    let mut shim = Shim::start();
    // Each declared tool is named in the answer.
    let tools: Vec<String> = (0..40_000).map(|i| format!("tool-{i}")).collect();
    let header = format!("---\nallowed-tools: [{}]\n---\n", tools.join(", "));
    let (status, answer) = shim.scan(&header);
    assert_eq!(status, 500);
    assert!(answer.contains("exit status: 1\""), "{answer}");
    let mut why = String::new();
    shim.log.read_line(&mut why).expect("worker's error");
    assert!(why.contains("too big"), "{why}");
}
