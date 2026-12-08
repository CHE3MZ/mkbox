//! The policy model that describes what a sandboxed process may do.

pub mod filesystem;

pub use filesystem::{FilesystemPolicy, PathEntry};
