//! Errors returned while preparing or running a sandbox.

use std::path::PathBuf;

/// The result type used by the mkbox API.
pub type Result<T> = std::result::Result<T, SandboxError>;

/// A failure that stopped a sandbox from being prepared or run.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SandboxError {
    /// The requested policy cannot be enforced on this host.
    #[error("the policy cannot be enforced on this host: {0}")]
    Unsatisfiable(String),

    /// The policy is malformed or contradicts itself.
    #[error("invalid sandbox policy: {0}")]
    InvalidPolicy(String),

    /// The configuration file is malformed or names something that does not exist.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// The selected backend is missing at runtime.
    #[error("backend {backend} is unavailable: {reason}")]
    BackendUnavailable {
        /// The backend that was requested.
        backend: String,
        /// Why it cannot run here.
        reason: String,
    },

    /// An explicit backend choice cannot run, so mkbox refuses to downgrade.
    #[error("backend {backend} was requested but cannot run here: {reason}")]
    BackendRejected {
        /// The backend that was requested.
        backend: String,
        /// Why it cannot run here.
        reason: String,
    },

    /// The operating system failed to start the process.
    #[error("failed to start the sandboxed process: {0}")]
    Spawn(String),

    /// A path in the policy could not be resolved.
    #[error("could not resolve {path}: {reason}")]
    Path {
        /// The path that failed to resolve.
        path: PathBuf,
        /// Why it failed.
        reason: String,
    },

    /// The sandboxed command ran longer than its timeout.
    #[error("the command exceeded its {seconds} second timeout")]
    Timeout {
        /// The timeout that was exceeded.
        seconds: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::SandboxError;

    #[test]
    fn unsatisfiable_displays_its_reason() {
        let error = SandboxError::Unsatisfiable("no read fence".to_owned());
        assert_eq!(
            error.to_string(),
            "the policy cannot be enforced on this host: no read fence",
        );
    }

    #[test]
    fn backend_unavailable_names_the_backend_and_reason() {
        let error = SandboxError::BackendUnavailable {
            backend: "windows-elevated".to_owned(),
            reason: "run setup first".to_owned(),
        };
        assert_eq!(
            error.to_string(),
            "backend windows-elevated is unavailable: run setup first",
        );
    }

    #[test]
    fn backend_rejected_names_the_backend_and_reason() {
        let error = SandboxError::BackendRejected {
            backend: "bwrap".to_owned(),
            reason: "it is only available on Linux".to_owned(),
        };
        assert_eq!(
            error.to_string(),
            "backend bwrap was requested but cannot run here: it is only available on Linux",
        );
    }

    #[test]
    fn path_error_keeps_the_path() {
        let error = SandboxError::Path {
            path: "/tmp/x".into(),
            reason: "missing".to_owned(),
        };
        assert!(error.to_string().contains("/tmp/x"));
    }

    #[test]
    fn timeout_reports_its_seconds() {
        let error = SandboxError::Timeout { seconds: 30 };
        assert_eq!(
            error.to_string(),
            "the command exceeded its 30 second timeout"
        );
    }

    #[test]
    fn invalid_config_displays_its_reason() {
        let error = SandboxError::InvalidConfig("unknown profile".to_owned());
        assert_eq!(error.to_string(), "invalid configuration: unknown profile");
    }
}
