//! The macOS backend for mkbox.
//!
//! This crate generates a Seatbelt profile and applies it with `sandbox_init`
//! around the confined process. It is a member of the workspace so the facade
//! can depend on it behind a target condition.
