//! The Linux backend for mkbox.
//!
//! This crate builds the bubblewrap invocation, the seccomp BPF filter, and the
//! Landlock ruleset that confine a process on Linux. It is a member of the
//! workspace so the facade can depend on it behind a target condition.
