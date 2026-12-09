//! The command a sandbox runs and the argv a backend prepares.

use std::path::PathBuf;

/// A command to run inside a sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// The program to run.
    pub program: String,
    /// Arguments passed to the program.
    pub args: Vec<String>,
    /// The directory the process starts in.
    pub cwd: PathBuf,
}

/// A command prepared for a specific backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedCommand {
    /// The program to spawn, which is the backend launcher.
    pub program: PathBuf,
    /// Arguments passed to the launcher, ending with the sandboxed command.
    pub args: Vec<String>,
    /// Environment variables to set on the launcher.
    pub env: Vec<(String, String)>,
}
