//! End-to-end feature checks for the Windows backend.
//!
//! The account scenarios need the provisioned sandbox account (and, for the
//! elevated tier, the fence), so they are ignored and run after setup. The rest
//! only need the CLI and run everywhere.

#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_mkbox");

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

fn system32() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map_or_else(|| PathBuf::from("C:\\Windows"), PathBuf::from)
        .join("System32")
}

#[test]
fn health_reports_cleanly() {
    let sandbox = Sandbox::new("version: 1\n");
    let output = sandbox.run(&["--health"]);
    assert!(
        output.status.success(),
        "health failed: {}",
        stderr(&output)
    );
}

#[test]
fn psec_is_reported_unavailable() {
    let sandbox = Sandbox::new("version: 1\n");
    let output = sandbox.run(&["--backend", "psec", "--", "cmd", "/C", "exit 0"]);
    assert!(
        !output.status.success(),
        "psec ran despite being unavailable"
    );
    assert!(
        stderr(&output).contains("psec"),
        "the psec refusal was not reported: {}",
        stderr(&output)
    );
}

#[test]
fn a_pty_is_reported_unsupported() {
    let sandbox = Sandbox::new("version: 1\n");
    let output = sandbox.run(&["--pty", "--", "cmd", "/C", "exit 0"]);
    assert!(!output.status.success(), "a windows pseudo-terminal ran");
    assert!(
        stderr(&output).contains("pseudo-terminal"),
        "the pty refusal was not reported: {}",
        stderr(&output)
    );
}

#[test]
#[ignore = "needs the provisioned sandbox account and the installed fence"]
#[expect(clippy::too_many_lines)]
fn the_account_sandbox_confines_writes_reads_and_network() {
    // The sandbox working directory is System32, which the account can reach,
    // and writes land in a world-traversable directory under Public rather than
    // the caller's profile.
    let public = std::env::var_os("PUBLIC")
        .map_or_else(|| PathBuf::from("C:\\Users\\Public"), PathBuf::from);
    let work = public.join(format!("mkbox-feature-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).expect("work dir");
    let yaml = work.to_string_lossy().replace('\\', "/");
    let config = format!(
        "version: 1\nfilesystem:\n  allow_write: [\"{yaml}\"]\n  deny_read: [\"{yaml}/secret.txt\"]\nnetwork:\n  allowed_domains: [\"example.com\"]\nenvironment:\n  set:\n    MKBOX_FEATURE: feature-on\nviolations:\n  on: warn\nprocess:\n  timeout_seconds: 30\n"
    );
    let config_path = work.join("mkbox.yml");
    std::fs::write(&config_path, &config).expect("config");
    std::fs::write(work.join("secret.txt"), "top secret\r\n").expect("secret");

    let system32 = system32();
    let base = [
        "-c",
        config_path.to_str().expect("config path"),
        "-d",
        system32.to_str().expect("system32"),
    ];
    let run = |rest: &[&str]| -> Output {
        let mut args: Vec<&str> = base.to_vec();
        args.extend_from_slice(rest);
        Command::new(BIN)
            .args(&args)
            .current_dir(&work)
            .output()
            .expect("run mkbox")
    };

    let out = run(&["--", "cmd", "/C", "echo feature-ok"]);
    assert!(
        stdout(&out).contains("feature-ok"),
        "the output was not captured: {}",
        stderr(&out)
    );

    let out_file = work.join("out.txt");
    let write = run(&[
        "--",
        "cmd",
        "/C",
        &format!("echo hi> {}", out_file.display()),
    ]);
    assert!(write.status.success(), "write failed: {}", stderr(&write));
    assert!(out_file.exists(), "out.txt was not written");

    let env = run(&["--", "cmd", "/C", "echo %MKBOX_FEATURE%"]);
    assert_eq!(
        stdout(&env).trim(),
        "feature-on",
        "environment: {}",
        stderr(&env)
    );

    let secret = work.join("secret.txt");
    let read = run(&["--", "cmd", "/C", &format!("type {}", secret.display())]);
    assert!(!read.status.success(), "a denied read succeeded");

    let allowed = run(&[
        "--",
        "curl.exe",
        "-s",
        "-o",
        "NUL",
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

    let denied = run(&[
        "--id",
        "tool1",
        "--",
        "curl.exe",
        "-s",
        "-o",
        "NUL",
        "--max-time",
        "10",
        "http://example.org",
    ]);
    assert_ne!(
        stdout(&denied).trim(),
        "200",
        "an unlisted host was reachable"
    );
    let message = stderr(&denied);
    assert!(
        message.contains("refused"),
        "the refusal was not reported: {message}"
    );
    assert!(
        message.contains("tool1"),
        "the command id was not attributed: {message}"
    );

    let timed = run(&["-t", "2", "--", "cmd", "/C", "ping -n 30 127.0.0.1 > NUL"]);
    assert!(
        !timed.status.success(),
        "a command past its timeout succeeded"
    );
    assert!(
        stderr(&timed).contains("timed out"),
        "the timeout was not reported: {}",
        stderr(&timed)
    );

    let _ = std::fs::remove_dir_all(&work);
}
