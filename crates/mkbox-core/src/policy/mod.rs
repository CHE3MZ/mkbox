//! The policy model that describes what a sandboxed process may do.

pub mod filesystem;
pub mod network;

pub use filesystem::{FilesystemPolicy, PathEntry};
pub use network::{DomainRule, IpCidr, NetworkPolicy};

use crate::error::Result;

/// The full policy for a sandboxed process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxPolicy {
    /// What the process may read and write.
    pub filesystem: FilesystemPolicy,
    /// Where the process may connect.
    pub network: NetworkPolicy,
}

impl SandboxPolicy {
    /// Check that every rule in the policy is well formed.
    ///
    /// # Errors
    ///
    /// Returns [`crate::SandboxError::InvalidPolicy`] from the filesystem or
    /// network rules.
    pub fn validate(&self) -> Result<()> {
        self.filesystem.validate()?;
        self.network.validate()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::SandboxPolicy;
    use crate::policy::filesystem::{FilesystemPolicy, PathEntry};

    #[test]
    fn a_default_policy_validates() {
        assert!(SandboxPolicy::default().validate().is_ok());
    }

    #[test]
    fn a_filesystem_error_is_reported() {
        let policy = SandboxPolicy {
            filesystem: FilesystemPolicy {
                deny_read: vec![PathEntry::glob("")],
                ..FilesystemPolicy::default()
            },
            ..SandboxPolicy::default()
        };
        assert!(policy.validate().is_err());
    }
}
