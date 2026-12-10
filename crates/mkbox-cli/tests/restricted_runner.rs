//! The restricted runner stage, exercised through the built CLI.
//!
//! The broker half is `mkbox_windows::spawn`, which logs on as the sandbox
//! account and starts the CLI in `--runner` mode. The runner then starts the
//! target under a write-restricted token of the account's own token.

#![cfg(windows)]

use std::io::Read;
use std::path::PathBuf;

#[test]
fn the_runner_runs_the_target_as_the_sandbox_account() {
    let Some(runner) = stage_runner() else {
        return;
    };
    let args = vec![
        "--runner".to_owned(),
        "cmd".to_owned(),
        "/C".to_owned(),
        "echo mkbox-runner-output & exit 7".to_owned(),
    ];
    let filesystem = mkbox_core::FilesystemPolicy::default();
    let program = runner.to_string_lossy().into_owned();
    let log = runner.with_extension("log");
    let env = vec![(
        "MKBOX_RUNNER_LOG".to_owned(),
        log.to_string_lossy().into_owned(),
    )];
    match mkbox_windows::spawn(&filesystem, &program, &args, &env, &[], false, &system32()) {
        Ok(mut process) => {
            let mut output = process.take_output().expect("captured output");
            let mut text = String::new();
            output.read_to_string(&mut text).expect("read output");
            let status = process.wait().expect("wait for the runner");
            let message = std::fs::read_to_string(&log).unwrap_or_default();
            assert_eq!(status.code(), Some(7), "runner log: {message}");
            assert!(text.contains("mkbox-runner-output"), "captured: {text:?}");
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!("the restricted runner failed to start: {error}"),
    }
    if let Some(parent) = runner.parent() {
        let _ = std::fs::remove_dir_all(parent);
    }
}

/// Copy the built CLI somewhere the sandbox account can read it, and return the
/// copy. Returns `None` when the account is not provisioned.
fn stage_runner() -> Option<PathBuf> {
    let public = std::env::var_os("PUBLIC").map_or_else(std::env::temp_dir, PathBuf::from);
    let directory = public.join(format!("mkbox-runner-{}", std::process::id()));
    std::fs::create_dir_all(&directory).ok()?;
    let runner = directory.join("mkbox.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_mkbox"), &runner).ok()?;
    Some(runner)
}

fn system32() -> PathBuf {
    let root =
        std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from("C:\\Windows"), PathBuf::from);
    root.join("System32")
}
