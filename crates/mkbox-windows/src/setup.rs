//! Run the elevated setup script.

use std::io;
use std::path::{Path, PathBuf};

/// The setup script bundled into the library.
const SETUP_SCRIPT: &str = include_str!("mkbox-setup.ps1");

/// What a setup call should do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupAction {
    /// Install the sandbox account and the egress fence.
    Install,
    /// Remove them.
    Uninstall,
}

/// Write the setup script and run it elevated.
///
/// The script provisions the sandbox account named `account` and grants the
/// runner access, then calls back into the current executable to install or
/// remove the fence. It is the same work `--setup` does, exposed so a host can
/// run it directly.
///
/// # Errors
///
/// Returns the IO error when the script cannot be written or the elevated
/// PowerShell cannot be started, and a failed-status error when the script exits
/// non-zero.
pub fn setup(action: SetupAction, account: &str) -> io::Result<()> {
    let directory = std::env::var_os("LOCALAPPDATA")
        .map_or_else(std::env::temp_dir, PathBuf::from)
        .join("mkbox");
    std::fs::create_dir_all(&directory)?;
    let script = directory.join("mkbox-setup.ps1");
    std::fs::write(&script, SETUP_SCRIPT).map_err(|_| {
        io::Error::other(crate::setup_error::SetupErrorCode::ScriptWriteFailed.label())
    })?;
    crate::setup_error::clear_report();

    let exe = std::env::current_exe()?;
    let command = setup_command(action, account, &script, &exe);
    let status = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &command,
        ])
        .status()
        .map_err(|_| {
            io::Error::other(crate::setup_error::SetupErrorCode::HelperLaunchFailed.label())
        })?;
    if status.success() {
        if action == SetupAction::Install && !crate::wfp::setup_version_matches() {
            return Err(io::Error::other(
                crate::setup_error::SetupErrorCode::VersionMismatch.label(),
            ));
        }
        crate::setup_error::clear_report();
        Ok(())
    } else {
        Err(crate::setup_error::setup_error(
            crate::setup_error::SetupErrorCode::HelperExitNonzero,
            Some(status),
        ))
    }
}

/// The PowerShell command that elevates and runs the setup script.
fn setup_command(action: SetupAction, account: &str, script: &Path, exe: &Path) -> String {
    let action_name = match action {
        SetupAction::Install => "install",
        SetupAction::Uninstall => "uninstall",
    };
    let account = account.replace('\'', "''");
    format!(
        "Start-Process -FilePath powershell -Verb RunAs -Wait -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','\"{}\"','{action_name}','-MkboxExe','\"{}\"','-AccountName','{account}'",
        script.display(),
        exe.display()
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{SetupAction, setup_command};

    #[test]
    fn the_setup_script_is_bundled() {
        assert!(super::SETUP_SCRIPT.contains("$AccountName"));
        assert!(super::SETUP_SCRIPT.contains("'mkbox-sandbox'"));
        assert!(super::SETUP_SCRIPT.contains("Remove-SandboxProfile"));
        assert!(super::SETUP_SCRIPT.contains("Set-ReadAccess 'grant'"));
        assert!(super::SETUP_SCRIPT.contains("Program Files"));
        assert!(super::SETUP_SCRIPT.contains("ProgramData"));
    }

    #[test]
    fn the_setup_command_names_the_account() {
        let command = setup_command(
            SetupAction::Install,
            "custom-sandbox",
            Path::new("s.ps1"),
            Path::new("m.exe"),
        );
        assert!(
            command.contains("'-AccountName','custom-sandbox'"),
            "{command}"
        );
        assert!(command.contains("'-MkboxExe'"), "{command}");
        assert!(command.contains("'install'"), "{command}");
    }
}
