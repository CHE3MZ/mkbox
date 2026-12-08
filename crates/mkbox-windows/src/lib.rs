//! The Windows backend for mkbox.
//!
//! This crate holds the restricted-token, elevated-account, and PSEC paths. It
//! is the only crate in the workspace that allows unsafe code, because the
//! Windows security APIs it calls are unsafe. It is a member of the workspace
//! so the facade can depend on it behind a target condition.
