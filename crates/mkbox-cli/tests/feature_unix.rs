//! End-to-end feature checks for the Linux and macOS backends.
//!
//! These drive the built `mkbox` binary against a real backend, so they are
//! ignored by default and run explicitly where `bubblewrap` or `sandbox-exec`
//! and network access are available.

#![cfg(not(windows))]

use std::path::Path;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_mkbox");

const CONFIG: &str = r#"version: 1
filesystem:
  allow_write: ["."]
  deny_read: ["secret.txt"]
network:
  allowed_domains: ["example.com"]
environment:
  set:
    MKBOX_FEATURE: feature-on
violations:
  on: warn
process:
  timeout_seconds: 30
"#;

struct Sandbox {
    dir: tempfile::TempDir,
}

impl Sandbox {
    fn new(config: &str) -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(dir.path().join("mkbox.yml"), config).expect("write config");
        Self { dir }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(BIN)
            .args(args)
            .current_dir(self.path())
            .output()
            .expect("run mkbox")
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn can_deny_reads(sandbox: &Sandbox) -> bool {
    let health = sandbox.run(&["--health", "--json"]);
    assert!(
        health.status.success(),
        "health failed: {}",
        stderr(&health)
    );
    let value: serde_json::Value =
        serde_json::from_slice(&health.stdout).expect("parse health json");
    value["capabilities"]["read_deny"]
        .as_bool()
        .unwrap_or(false)
}

#[test]
#[ignore = "needs a Linux or macOS backend and network access"]
fn the_backend_confines_writes_reads_and_network() {
    #[cfg(target_os = "macos")]
    if !Path::new("/usr/bin/sandbox-exec").exists() {
        eprintln!("skipping: /usr/bin/sandbox-exec is not present");
        return;
    }

    let sandbox = Sandbox::new(CONFIG);
    std::fs::write(sandbox.path().join("secret.txt"), "top secret\n").expect("secret");

    let write = sandbox.run(&["--", "sh", "-c", "printf written > out.txt"]);
    assert!(write.status.success(), "write failed: {}", stderr(&write));
    assert_eq!(
        std::fs::read_to_string(sandbox.path().join("out.txt")).expect("read out"),
        "written"
    );

    let read = sandbox.run(&["--", "cat", "secret.txt"]);
    if can_deny_reads(&sandbox) {
        assert!(
            !stdout(&read).contains("top secret"),
            "the denied content was readable"
        );
        #[cfg(target_os = "macos")]
        assert!(
            !read.status.success(),
            "macOS should refuse the denied read"
        );
    }

    let env = sandbox.run(&["--", "sh", "-c", "printf %s \"$MKBOX_FEATURE\""]);
    assert_eq!(
        stdout(&env),
        "feature-on",
        "environment not applied: {}",
        stderr(&env)
    );

    // Plain HTTP, so the macOS system curl does not need keychain access for
    // TLS inside the sandbox.
    let allowed = sandbox.run(&[
        "--",
        "curl",
        "-s",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "--retry",
        "2",
        "--max-time",
        "20",
        "http://example.com",
    ]);
    assert_eq!(
        stdout(&allowed).trim(),
        "200",
        "the allowed host failed: {}",
        stderr(&allowed)
    );

    let denied = sandbox.run(&[
        "--",
        "curl",
        "-s",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "--max-time",
        "10",
        "http://example.org",
    ]);
    assert_ne!(
        stdout(&denied).trim(),
        "200",
        "an unlisted host was reachable"
    );
    assert!(
        stderr(&denied).contains("refused"),
        "the refusal was not reported: {}",
        stderr(&denied)
    );

    let timed = sandbox.run(&["-t", "2", "--", "sleep", "30"]);
    assert!(
        !timed.status.success(),
        "a command past its timeout succeeded"
    );
    assert!(
        stderr(&timed).contains("timed out"),
        "the timeout was not reported: {}",
        stderr(&timed)
    );

    let pty = sandbox.run(&["--pty", "--", "sh", "-c", "printf pty-ok"]);
    assert!(
        stdout(&pty).contains("pty-ok"),
        "the pty failed: {}",
        stderr(&pty)
    );
}
