//! Integration tests for spawning a sandboxed process.

use std::path::PathBuf;

use mkbox::{
    Availability, BackendOptions, BackendSelection, Command, Platform, SandboxError, SandboxPolicy,
    spawn,
};

#[test]
fn an_unsandboxed_command_runs() {
    let (program, args) = if cfg!(windows) {
        ("cmd", vec!["/C".to_owned(), "exit 0".to_owned()])
    } else {
        ("true", Vec::new())
    };
    let command = Command {
        program: program.to_owned(),
        args,
        cwd: PathBuf::from("."),
        id: None,
        env: Vec::new(),
        env_remove: Vec::new(),
        clear_env: false,
    };
    let status = mkbox::run_unsandboxed(&command)
        .expect("spawn unsandboxed")
        .wait()
        .expect("wait");
    assert!(status.success());
}

#[test]
fn psec_without_support_is_rejected() {
    let command = Command {
        program: "true".to_owned(),
        args: Vec::new(),
        cwd: PathBuf::from("/"),
        id: None,
        env: Vec::new(),
        env_remove: Vec::new(),
        clear_env: false,
    };
    let error = spawn(
        &SandboxPolicy::default(),
        &command,
        BackendSelection::Psec,
        Platform::Windows,
        Availability::default(),
        &BackendOptions::default(),
    )
    .expect_err("psec needs host support");
    assert!(matches!(error, SandboxError::BackendRejected { .. }));
}
