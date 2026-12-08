//! Filesystem access rules for a sandbox policy.

use std::path::PathBuf;

use crate::error::{Result, SandboxError};

/// One entry in a filesystem allow or deny list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathEntry {
    /// A glob pattern. A relative pattern resolves against the sandbox working
    /// directory, and a leading `~` expands to the user's home directory.
    Glob(String),
    /// A path that is always taken literally and is never read as a glob.
    Literal(PathBuf),
    /// The platform root. This is `/` on Unix and the fixed drives on Windows.
    All,
}

impl PathEntry {
    /// Build a glob entry.
    #[must_use]
    pub fn glob(pattern: impl Into<String>) -> Self {
        Self::Glob(pattern.into())
    }

    /// Build a literal entry.
    #[must_use]
    pub fn literal(path: impl Into<PathBuf>) -> Self {
        Self::Literal(path.into())
    }

    /// The platform root.
    #[must_use]
    pub fn all() -> Self {
        Self::All
    }

    /// The pattern when this entry is a glob, and `None` otherwise.
    #[must_use]
    pub fn pattern(&self) -> Option<&str> {
        match self {
            Self::Glob(pattern) => Some(pattern),
            Self::Literal(_) | Self::All => None,
        }
    }
}

/// Filesystem access rules.
///
/// Reads are allowed everywhere by default, and [`deny_read`](Self::deny_read)
/// removes paths from that blanket allow. Writes are denied everywhere by
/// default, and [`allow_write`](Self::allow_write) opens specific paths. A deny
/// entry wins over an allow entry at the same path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilesystemPolicy {
    /// Paths that may not be read.
    pub deny_read: Vec<PathEntry>,
    /// Paths re-allowed for reading inside a denied region.
    pub allow_read: Vec<PathEntry>,
    /// Paths that may be written.
    pub allow_write: Vec<PathEntry>,
    /// Paths that may not be written, even inside an allowed region.
    pub deny_write: Vec<PathEntry>,
}

impl FilesystemPolicy {
    /// Check that every entry is well formed.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::InvalidPolicy`] when an entry is empty, or when a
    /// deny glob ends in a path separator. A trailing separator becomes part of
    /// the compiled pattern and the pattern then matches nothing.
    pub fn validate(&self) -> Result<()> {
        for entry in &self.deny_read {
            validate_deny(entry)?;
        }
        for entry in &self.deny_write {
            validate_deny(entry)?;
        }
        for entry in &self.allow_read {
            validate_allow(entry)?;
        }
        for entry in &self.allow_write {
            validate_allow(entry)?;
        }
        Ok(())
    }
}

fn validate_allow(entry: &PathEntry) -> Result<()> {
    ensure_not_empty(entry)
}

fn validate_deny(entry: &PathEntry) -> Result<()> {
    ensure_not_empty(entry)?;
    if let PathEntry::Glob(pattern) = entry
        && (pattern.ends_with('/') || pattern.ends_with('\\'))
    {
        return Err(SandboxError::InvalidPolicy(format!(
            "a deny glob must not end in a path separator: {pattern}"
        )));
    }
    Ok(())
}

fn ensure_not_empty(entry: &PathEntry) -> Result<()> {
    let is_empty = match entry {
        PathEntry::Glob(pattern) => pattern.is_empty(),
        PathEntry::Literal(path) => path.as_os_str().is_empty(),
        PathEntry::All => false,
    };
    if is_empty {
        return Err(SandboxError::InvalidPolicy(
            "a path entry must not be empty".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{FilesystemPolicy, PathEntry};
    use std::path::PathBuf;

    #[test]
    fn glob_keeps_its_pattern() {
        let entry = PathEntry::glob("**/.env");
        assert_eq!(entry.pattern(), Some("**/.env"));
    }

    #[test]
    fn literal_has_no_pattern() {
        let entry = PathEntry::literal("/tmp/work");
        assert_eq!(entry.pattern(), None);
        assert_eq!(entry, PathEntry::Literal(PathBuf::from("/tmp/work")));
    }

    #[test]
    fn all_is_the_platform_root() {
        assert_eq!(PathEntry::all(), PathEntry::All);
    }

    #[test]
    fn default_policy_validates() {
        let policy = FilesystemPolicy::default();
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn empty_glob_is_rejected() {
        let policy = FilesystemPolicy {
            deny_read: vec![PathEntry::glob("")],
            ..FilesystemPolicy::default()
        };
        assert!(policy.validate().is_err());
    }

    #[test]
    fn empty_literal_is_rejected() {
        let policy = FilesystemPolicy {
            allow_read: vec![PathEntry::literal(PathBuf::new())],
            ..FilesystemPolicy::default()
        };
        assert!(policy.validate().is_err());
    }

    #[test]
    fn deny_glob_ending_in_separator_is_rejected() {
        for pattern in ["src/", "src\\"] {
            let policy = FilesystemPolicy {
                deny_write: vec![PathEntry::glob(pattern)],
                ..FilesystemPolicy::default()
            };
            assert!(policy.validate().is_err(), "expected {pattern} to fail");
        }
    }

    #[test]
    fn allow_glob_ending_in_separator_is_accepted() {
        let policy = FilesystemPolicy {
            allow_write: vec![PathEntry::glob("src/")],
            ..FilesystemPolicy::default()
        };
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn deny_all_is_accepted() {
        let policy = FilesystemPolicy {
            deny_read: vec![PathEntry::all()],
            ..FilesystemPolicy::default()
        };
        assert!(policy.validate().is_ok());
    }
}
