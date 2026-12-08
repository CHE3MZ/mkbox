//! mkbox runs processes under operating system native confinement.
//!
//! You describe what a process may do with a policy, and mkbox picks the
//! strongest backend the host can run. Filesystem and network rules are
//! enforced by the platform rather than by trusting the process itself.
//!
//! This crate is the public facade. It re-exports the core types and, as the
//! platform backends land, the entry points that run a sandboxed process.

pub use mkbox_core::{
    Availability, BackendName, BackendSelection, CONFIG_VERSION, Command, Config, DegradedReason,
    DomainRule, FilesystemConfig, FilesystemPolicy, NetworkConfig, NetworkEnforcement,
    NetworkPolicy, PathEntry, Platform, PolicyRequirements, PreparedCommand, ProfileConfig,
    Resolution, Result, SandboxCapabilities, SandboxError, SandboxPolicy, Tier, VERSION, resolve,
};
