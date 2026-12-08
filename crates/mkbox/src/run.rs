//! Spawning a sandboxed process.

use std::io;
use std::process::{Child, ExitStatus};

use mkbox_core::{
    Availability, BackendSelection, Command, Platform, Resolution, Result, SandboxError,
    SandboxPolicy, Tier, resolve,
};

/// A spawned sandboxed process.
#[derive(Debug)]
pub struct SandboxedProcess {
    resolution: Resolution,
    child: Child,
}

impl SandboxedProcess {
    /// The backend and guarantees chosen for this process.
    #[must_use]
    pub fn resolution(&self) -> &Resolution {
        &self.resolution
    }

    /// The backend that was chosen.
    #[must_use]
    pub fn tier(&self) -> Tier {
        self.resolution.tier
    }

    /// The process id.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.child.id()
    }

    /// The underlying child, for streaming its standard streams.
    #[must_use]
    pub fn child(&mut self) -> &mut Child {
        &mut self.child
    }

    /// Wait for the process to exit.
    ///
    /// # Errors
    ///
    /// Returns the IO error from waiting.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        self.child.wait()
    }

    /// Kill the process.
    ///
    /// # Errors
    ///
    /// Returns the IO error from killing.
    pub fn kill(&mut self) -> io::Result<()> {
        self.child.kill()
    }
}

/// Spawn `command` under `policy`.
///
/// `selection` picks the backend, `platform` is the OS to target, and
/// `availability` says what the host can currently provide.
///
/// # Errors
///
/// Returns an error from backend resolution, and
/// [`SandboxError::BackendUnavailable`] when the chosen backend is not
/// implemented on this platform yet.
pub fn spawn(
    policy: &SandboxPolicy,
    command: &Command,
    selection: BackendSelection,
    platform: Platform,
    availability: Availability,
) -> Result<SandboxedProcess> {
    let resolution = resolve(selection, platform, availability, policy)?;

    #[cfg(target_os = "linux")]
    {
        if resolution.tier == Tier::LinuxBwrap {
            return spawn_linux(policy, command, resolution);
        }
    }

    #[cfg(target_os = "macos")]
    {
        if resolution.tier == Tier::MacosSeatbelt {
            return spawn_macos(policy, command, resolution);
        }
    }

    Err(SandboxError::BackendUnavailable {
        backend: format!("{:?}", resolution.tier),
        reason: format!(
            "not implemented on this platform yet (cannot run {})",
            command.program
        ),
    })
}

#[cfg(target_os = "linux")]
fn spawn_linux(
    policy: &SandboxPolicy,
    command: &Command,
    resolution: Resolution,
) -> Result<SandboxedProcess> {
    let context = mkbox_core::ResolveContext::new(command.cwd.clone());
    let resolved = mkbox_core::resolve_policy(policy, &context)?;
    let options = mkbox_linux::BwrapOptions {
        apply_helper: mkbox_linux::locate_apply_helper(),
        ..mkbox_linux::BwrapOptions::default()
    };
    let prepared = mkbox_linux::prepare(&resolved, command, &options)?;
    spawn_prepared(&prepared, &command.cwd, resolution)
}

#[cfg(target_os = "macos")]
fn spawn_macos(
    policy: &SandboxPolicy,
    command: &Command,
    resolution: Resolution,
) -> Result<SandboxedProcess> {
    let context = mkbox_core::ResolveContext::new(command.cwd.clone());
    let resolved = mkbox_core::resolve_policy(policy, &context)?;
    let prepared = mkbox_macos::prepare(&resolved, command)?;
    spawn_prepared(&prepared, &command.cwd, resolution)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn spawn_prepared(
    prepared: &mkbox_core::PreparedCommand,
    cwd: &std::path::Path,
    resolution: Resolution,
) -> Result<SandboxedProcess> {
    let child = std::process::Command::new(&prepared.program)
        .args(&prepared.args)
        .current_dir(cwd)
        .spawn()
        .map_err(|error| {
            SandboxError::Spawn(format!(
                "could not run {}: {error}",
                prepared.program.display()
            ))
        })?;
    Ok(SandboxedProcess { resolution, child })
}
