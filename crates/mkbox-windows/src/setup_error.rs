//! Structured setup errors and install version records.
//!
//! The elevated setup script writes a small JSON report before exiting with a
//! failure, so the unelevated caller can return a typed error instead of a bare
//! PowerShell exit status. The installed version lets `--setup install` detect
//! a setup from an older mkbox release and refresh it.

use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// The setup version installed by this build.
pub const SETUP_VERSION: u32 = 1;

/// Common elevated setup failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupErrorCode {
    /// The setup command was not run from an elevated shell.
    ElevationRequired,
    /// The setup script could not be written to local app data.
    ScriptWriteFailed,
    /// The elevated PowerShell process failed to start.
    HelperLaunchFailed,
    /// The elevated script exited non-zero without a structured report.
    HelperExitNonzero,
    /// Installing the WFP egress fence failed.
    FenceInstallFailed,
    /// Removing the WFP egress fence failed.
    FenceUninstallFailed,
    /// The installed setup version does not match this build.
    VersionMismatch,
    /// Another setup step failed.
    SetupFailed,
}

/// A failure report written by the elevated setup script.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupErrorReport {
    /// The failure category.
    pub code: SetupErrorCode,
    /// A short description of the failure.
    pub message: String,
}

impl SetupErrorCode {
    /// A short human-readable label for the code.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::ElevationRequired => "administrator privileges are required",
            Self::ScriptWriteFailed => "could not write the setup script",
            Self::HelperLaunchFailed => "could not start the elevated setup",
            Self::HelperExitNonzero => "the elevated setup failed",
            Self::FenceInstallFailed => "could not install the egress fence",
            Self::FenceUninstallFailed => "could not remove the egress fence",
            Self::VersionMismatch => "the installed setup belongs to another version",
            Self::SetupFailed => "the sandbox setup failed",
        }
    }
}

fn state_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map_or_else(std::env::temp_dir, PathBuf::from)
        .join("mkbox")
}

/// Path of the setup error report.
#[must_use]
pub fn report_path() -> PathBuf {
    state_dir().join("setup-error.json")
}

/// Write a structured setup failure report.
///
/// # Errors
///
/// Returns the IO or serialization error when the report cannot be written.
pub fn write_report(report: &SetupErrorReport) -> io::Result<()> {
    let dir = state_dir();
    std::fs::create_dir_all(&dir)?;
    let text = serde_json::to_string_pretty(report)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    std::fs::write(report_path(), text)
}

/// Read a structured setup failure report, if one exists.
#[must_use]
pub fn read_report() -> Option<SetupErrorReport> {
    let text = std::fs::read_to_string(report_path()).ok()?;
    serde_json::from_str(&text).ok()
}

/// Remove any stale setup failure report.
pub fn clear_report() {
    let _ = std::fs::remove_file(report_path());
}

/// Build an IO error for a setup failure, preferring the structured report.
#[must_use]
pub fn setup_error(default: SetupErrorCode, status: Option<std::process::ExitStatus>) -> io::Error {
    if let Some(report) = read_report() {
        return io::Error::other(format!("{}: {}", report.code.label(), report.message));
    }
    match status {
        Some(status) => io::Error::other(format!("{} (exit {status})", default.label())),
        None => io::Error::other(default.label()),
    }
}

#[cfg(test)]
mod tests {
    use super::{SetupErrorCode, SetupErrorReport, clear_report, read_report, write_report};

    #[test]
    fn a_report_round_trips_and_clears() {
        let report = SetupErrorReport {
            code: SetupErrorCode::FenceInstallFailed,
            message: "access denied".to_owned(),
        };
        write_report(&report).expect("write report");
        assert_eq!(read_report(), Some(report));
        clear_report();
        assert_eq!(read_report(), None);
    }
}
