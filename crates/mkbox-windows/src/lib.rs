//! The Windows backend for mkbox.

#![warn(missing_docs)]
//!
//! This crate holds the restricted-token, elevated-account, and PSEC paths. It
//! is the only crate in the workspace that allows unsafe code, because the
//! Windows security APIs it calls are unsafe.

#[cfg(windows)]
mod acl;
#[cfg(windows)]
pub mod capability;
#[cfg(windows)]
pub mod credentials;
#[cfg(windows)]
pub mod deny_read_state;
#[cfg(windows)]
mod denybin;
#[cfg(windows)]
mod desktop;
#[cfg(windows)]
pub mod fs;
#[cfg(windows)]
pub mod launch_environment;
#[cfg(windows)]
mod no_reparse;
#[cfg(windows)]
mod probe;
#[cfg(windows)]
mod protect;
#[cfg(windows)]
pub mod psec;
#[cfg(windows)]
pub mod runner;
#[cfg(windows)]
mod setup;
#[cfg(windows)]
pub mod setup_error;
#[cfg(windows)]
mod spawn;
#[cfg(windows)]
mod token;
#[cfg(windows)]
pub mod wfp;

#[cfg(windows)]
pub use acl::{Sid, contains, deny, grant, remove};
#[cfg(windows)]
pub use credentials::SandboxCredentials;
#[cfg(windows)]
pub use denybin::DenyBin;
#[cfg(windows)]
pub use desktop::PrivateDesktop;
#[cfg(windows)]
pub use probe::availability;
#[cfg(windows)]
pub use setup::{SetupAction, setup};
#[cfg(windows)]
pub use spawn::{
    JobGuard, SandboxProcess, environment_block, launch_parts, run_as_sandbox, spawn,
    spawn_restricted,
};
#[cfg(windows)]
pub use token::RestrictedToken;
