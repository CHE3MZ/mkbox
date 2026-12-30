//! Core types shared by every mkbox crate.

#![warn(missing_docs)]
//!
//! This crate holds the policy model, backend resolution, and the config
//! layer. It uses only the standard library and no unsafe blocks, so the rest
//! of the workspace can depend on it freely.

pub mod backend;
pub mod cancel;
pub mod command;
pub mod config;
pub mod error;
pub mod policy;
pub mod resolve;
pub mod shim;
pub mod violation;

pub use backend::{
    Availability, BackendOptions, DegradedReason, LinuxOptions, MacosOptions, NetworkEnforcement,
    Platform, PolicyRequirements, Prerequisite, Resolution, SandboxCapabilities,
    Selection as BackendSelection, Tier, WindowsOptions, resolve,
};
pub use cancel::CancellationToken;
pub use command::{Command, PreparedCommand};
pub use config::{
    BackendName, CONFIG_VERSION, Config, EnvironmentConfig, FilesystemConfig, LinuxConfig,
    MacosConfig, NetworkConfig, ProcessConfig, ProfileConfig, ViolationAction, ViolationsConfig,
    WindowsConfig, WindowsTier,
};
pub use error::{Result, SandboxError};
pub use policy::{DomainRule, FilesystemPolicy, IpCidr, NetworkPolicy, PathEntry, SandboxPolicy};
pub use resolve::{ResolveContext, resolve_filesystem, resolve_policy};
pub use shim::{ResolvedCommand, resolve_command, resolve_in_path};
pub use violation::Violation;

/// The version of the mkbox crate family.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
