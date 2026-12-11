//! The account-free Windows restricted tier, exercised through the built CLI.
//!
//! It needs no provisioned account, so these run on a stock machine.

#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_mkbox");

/// A policy whose only writable path is the `allowed` subdirectory.
const CONFIG: &str = "version: 1\nbackend: standard\nwindows:\n  tier: restricted\nfilesystem:\n  allow_write:\n    - \"allowed\"\n";

#[test]
fn the_account_free_tier_runs_without_provisioning() {
    let dir = tempdir();
    std::fs::create_dir_all(dir.join("allowed")).expect("allowed dir");
    std::fs::write(dir.join("mkbox.yml"), CONFIG).expect("write config");
    let output = run(&dir, &["--", "cmd", "/C", "echo mkbox-account-free"]);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("mkbox-account-free"),
        "captured: {stdout:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_account_free_tier_blocks_writes_outside_the_allowed_path() {
    let dir = tempdir();
    // The temp directory can carry broad grants, so seal the root to the current
    // user alone. Then the capability SID is the only restricting group that
    // could allow a write, which is exactly what is under test.
    seal(&dir);
    std::fs::create_dir_all(dir.join("allowed")).expect("allowed dir");
    std::fs::write(dir.join("mkbox.yml"), CONFIG).expect("write config");

    let inside = run(&dir, &["--", "cmd", "/C", "echo hi>allowed\\inside.txt"]);
    assert!(
        dir.join("allowed").join("inside.txt").exists(),
        "the allowed write did not land: {}",
        String::from_utf8_lossy(&inside.stderr)
    );

    let _ = run(&dir, &["--", "cmd", "/C", "echo no>outside.txt"]);
    assert!(!dir.join("outside.txt").exists(), "a denied write landed");

    let _ = std::fs::remove_dir_all(&dir);
}

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run mkbox")
}

/// Grant the current user alone on `dir` and drop inherited access.
fn seal(dir: &Path) {
    let who = Command::new("whoami").output().expect("whoami");
    let user = String::from_utf8_lossy(&who.stdout).trim().to_owned();
    let grant = format!("{user}:(OI)(CI)F");
    let status = Command::new("icacls")
        .arg(dir)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg(&grant)
        .status()
        .expect("run icacls");
    assert!(status.success(), "icacls could not seal {}", dir.display());
}

fn tempdir() -> PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let path =
        std::env::temp_dir().join(format!("mkbox-restricted-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&path).expect("temp dir");
    path
}
