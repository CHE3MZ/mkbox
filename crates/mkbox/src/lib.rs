//! mkbox runs processes under operating system native confinement.

#![warn(missing_docs)]
//!
//! You describe what a process may do with a policy, and mkbox picks the
//! strongest backend the host can run. Filesystem and network rules are
//! enforced by the platform rather than by trusting the process itself.
//!
//! This crate is the public facade. It re-exports the core types and the
//! entry points that run a sandboxed process.

#[cfg(target_os = "linux")]
pub mod relay;
#[cfg(target_os = "linux")]
pub use mkbox_linux::landlock;
pub mod run;

pub use mkbox_core::{
    Availability, BackendName, BackendOptions, BackendSelection, CONFIG_VERSION, CancellationToken,
    Command, Config, DegradedReason, DomainRule, EnvironmentConfig, FilesystemConfig,
    FilesystemPolicy, IpCidr, LinuxConfig, LinuxOptions, MacosConfig, MacosOptions, NetworkConfig,
    NetworkEnforcement, NetworkPolicy, PathEntry, Platform, PolicyRequirements, PreparedCommand,
    Prerequisite, ProcessConfig, ProfileConfig, Resolution, ResolveContext, Result,
    SandboxCapabilities, SandboxError, SandboxPolicy, Tier, VERSION, Violation, ViolationAction,
    ViolationsConfig, WindowsConfig, WindowsOptions, WindowsTier, resolve, resolve_filesystem,
    resolve_policy,
};
#[cfg(windows)]
pub use mkbox_windows::{SetupAction, Sid, runner, setup};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use run::Session;
pub use run::{
    Output, SandboxedProcess, availability, check_prerequisite, run, run_unsandboxed, spawn,
};
#[cfg(windows)]
pub use run::{install_fence, uninstall_fence};
