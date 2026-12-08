//! Integration tests for spawning a sandboxed process.

use std::path::PathBuf;

use mkbox::{
    Availability, BackendSelection, Command, Platform, SandboxError, SandboxPolicy, spawn,
};

#[test]
fn a_tier_without_a_backend_reports_unavailable() {
    let command = Command {
        program: "true".to_owned(),
        args: Vec::new(),
        cwd: PathBuf::from("/"),
    };
    let error = spawn(
        &SandboxPolicy::default(),
        &command,
        BackendSelection::Auto,
        Platform::Windows,
        Availability::default(),
    )
    .expect_err("the windows backend is not implemented");
    assert!(matches!(error, SandboxError::BackendUnavailable { .. }));
}
