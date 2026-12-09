//! The Windows backend for mkbox.
//!
//! This crate holds the restricted-token, elevated-account, and PSEC paths. It
//! is the only crate in the workspace that allows unsafe code, because the
//! Windows security APIs it calls are unsafe.

#[cfg(windows)]
mod desktop;
#[cfg(windows)]
mod token;

#[cfg(windows)]
pub use desktop::PrivateDesktop;
#[cfg(windows)]
pub use token::RestrictedToken;
