//! Run the elevated setup script.

use std::io;
use std::path::PathBuf;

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
/// The script provisions the sandbox account and grants the runner access, then
/// calls back into the current executable to install or remove the fence. It is
/// the same work `--setup` does, exposed so a host can run it directly.
///
/// # Errors
///
/// Returns the IO error when the script cannot be written or the elevated
/// PowerShell cannot be started, and a failed-status error when the script exits
/// non-zero.
pub fn setup(action: SetupAction) -> io::Result<()> {
    let directory = std::env::var_os("LOCALAPPDATA")
        .map_or_else(std::env::temp_dir, PathBuf::from)
        .join("mkbox");
    std::fs::create_dir_all(&directory)?;
    let script = directory.join("mkbox-setup.ps1");
    std::fs::write(&script, SETUP_SCRIPT)?;

    let action_name = match action {
        SetupAction::Install => "install",
        SetupAction::Uninstall => "uninstall",
    };
    let exe = std::env::current_exe()?;
    let command = format!(
        "Start-Process -FilePath powershell -Verb RunAs -Wait -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','{}','{action_name}','-MkboxExe','{}'",
        script.display(),
        exe.display()
    );
    let status = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &command,
        ])
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "the setup script exited with {status}"
        )))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_setup_script_is_bundled() {
        assert!(super::SETUP_SCRIPT.contains("mkbox-sandbox"));
    }
}
