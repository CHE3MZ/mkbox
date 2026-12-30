//! Integration tests for spawning a sandboxed process.

use std::path::PathBuf;

#[cfg(windows)]
use mkbox::NetworkPolicy;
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

#[cfg(windows)]
#[test]
fn a_run_returns_the_command_output() {
    let command = Command {
        program: "cmd".to_owned(),
        args: vec!["/C".to_owned(), "echo mkbox-run-output".to_owned()],
        cwd: std::env::current_dir().expect("current dir"),
        id: None,
        env: Vec::new(),
        env_remove: Vec::new(),
        clear_env: false,
    };
    let output = mkbox::run(
        &SandboxPolicy::default(),
        &command,
        BackendSelection::Restricted,
        Platform::Windows,
        Availability::default(),
        &BackendOptions::default(),
    )
    .expect("run restricted");
    assert!(output.success());
    assert_eq!(output.exit_code(), Some(0));
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("mkbox-run-output"),
        "captured: {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[cfg(windows)]
#[test]
fn a_session_run_returns_the_command_output() {
    let session = mkbox::Session::new(&NetworkPolicy::default()).expect("session");
    let command = Command {
        program: "cmd".to_owned(),
        args: vec!["/C".to_owned(), "echo mkbox-session-output".to_owned()],
        cwd: std::env::current_dir().expect("current dir"),
        id: None,
        env: Vec::new(),
        env_remove: Vec::new(),
        clear_env: false,
    };
    let output = session
        .run(
            &SandboxPolicy::default(),
            &command,
            BackendSelection::Restricted,
            Platform::Windows,
            Availability::default(),
            &BackendOptions::default(),
        )
        .expect("session run");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("mkbox-session-output"),
        "captured: {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[cfg(unix)]
#[test]
fn a_cancelled_token_kills_the_sandbox() {
    use std::time::{Duration, Instant};

    let token = mkbox::CancellationToken::new();
    let mut options = BackendOptions::default();
    options.windows.cancel = Some(token.clone());
    let command = Command {
        program: "sleep".to_owned(),
        args: vec!["30".to_owned()],
        cwd: std::env::current_dir().expect("current dir"),
        id: None,
        env: Vec::new(),
        env_remove: Vec::new(),
        clear_env: false,
    };
    let mut process = mkbox::spawn(
        &SandboxPolicy::default(),
        &command,
        BackendSelection::Auto,
        Platform::current(),
        mkbox::availability(),
        &options,
    )
    .expect("spawn sleep");
    let stopper = token.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        stopper.cancel();
    });
    let start = Instant::now();
    let status = process.wait().expect("wait");
    assert!(!status.success());
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[cfg(target_os = "linux")]
#[test]
fn a_run_returns_output_with_bubblewrap() {
    let command = Command {
        program: "sh".to_owned(),
        args: vec!["-c".to_owned(), "echo mkbox-run-output".to_owned()],
        cwd: std::env::current_dir().expect("current dir"),
        id: None,
        env: Vec::new(),
        env_remove: Vec::new(),
        clear_env: false,
    };
    // Bubblewrap is not present in every test environment. Skip when it cannot
    // run rather than fail the suite.
    let Ok(output) = mkbox::run(
        &SandboxPolicy::default(),
        &command,
        BackendSelection::Bwrap,
        Platform::Linux,
        Availability::default(),
        &BackendOptions::default(),
    ) else {
        return;
    };
    assert!(output.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("mkbox-run-output"),
        "captured: {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
}
