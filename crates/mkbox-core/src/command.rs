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
    /// An identifier for this command, used to attribute violations.
    pub id: Option<String>,
    /// Environment variables to set.
    pub env: Vec<(String, String)>,
    /// Inherited environment variables to remove.
    pub env_remove: Vec<String>,
    /// Whether the process starts from an empty environment.
    pub clear_env: bool,
}

impl Command {
    /// A command for `program` with no environment changes.
    #[must_use]
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            cwd: PathBuf::new(),
            id: None,
            env: Vec::new(),
            env_remove: Vec::new(),
            clear_env: false,
        }
    }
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
    /// Inherited environment variables to remove.
    pub env_remove: Vec<String>,
    /// Whether the launcher starts from an empty environment.
    pub clear_env: bool,
}
