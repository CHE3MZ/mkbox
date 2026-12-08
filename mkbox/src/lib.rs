//! mkbox runs processes under operating system native confinement.
//!
//! You describe what a process may do with a policy, and mkbox picks the
//! strongest backend the host can run. Filesystem and network rules are
//! enforced by the platform rather than by trusting the process itself.

pub mod backend;
pub mod config;
pub mod error;
pub mod policy;

pub use backend::{
    Availability, DegradedReason, NetworkEnforcement, Platform, PolicyRequirements, Resolution,
    SandboxCapabilities, Selection as BackendSelection, Tier, resolve,
};
pub use config::{
    BackendName, CONFIG_VERSION, Config, FilesystemConfig, NetworkConfig, ProfileConfig,
};
pub use error::{Result, SandboxError};
pub use policy::{DomainRule, FilesystemPolicy, NetworkPolicy, PathEntry, SandboxPolicy};

/// The version of the mkbox crate.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
