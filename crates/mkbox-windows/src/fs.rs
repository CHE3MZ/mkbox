//! Apply a filesystem policy to the sandbox account.
//!
//! Reads are open by default, so the backend only has to remove read access
//! from denied paths. Writes are closed by default, so it grants write access
//! to allowed paths and stamps a deny over anything re-denied inside them.

use std::io;
use std::path::PathBuf;

use mkbox_core::{FilesystemPolicy, PathEntry};

use crate::acl::{Sid, deny, grant};

/// Rights granted or denied on a path.
pub mod rights {
    /// Read data, attributes, and extended attributes.
    pub const READ: u32 = 0x0012_0089;
    /// Write data, append, attributes, and extended attributes.
    pub const WRITE: u32 = 0x0012_0116;
    /// Delete the object itself.
    pub const DELETE: u32 = 0x0001_0000;
    /// Delete children of a directory.
    pub const DELETE_CHILD: u32 = 0x0000_0040;
}

/// One change to make on a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Let the account write to the path.
    GrantWrite,
    /// Let the account read the path again inside a denied region.
    GrantRead,
    /// Refuse writes to the path.
    DenyWrite,
    /// Refuse reads of the path.
    DenyRead,
}

impl Action {
    fn rights(self) -> u32 {
        match self {
            Self::GrantWrite => rights::WRITE | rights::DELETE,
            Self::GrantRead | Self::DenyRead => rights::READ,
            Self::DenyWrite => rights::WRITE | rights::DELETE | rights::DELETE_CHILD,
        }
    }

    fn deny(self) -> bool {
        matches!(self, Self::DenyWrite | Self::DenyRead)
    }
}

/// Work out the changes a policy implies, without touching the filesystem.
///
/// Entries are expected to be resolved already: a literal path, or the platform
/// root, which becomes every fixed drive root that exists.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidInput`] when a glob survived resolution.
pub fn plan(policy: &FilesystemPolicy) -> io::Result<Vec<(PathBuf, Action)>> {
    let mut actions = Vec::new();
    let groups = [
        (&policy.allow_write, Action::GrantWrite),
        (&policy.allow_read, Action::GrantRead),
        (&policy.deny_write, Action::DenyWrite),
        (&policy.deny_read, Action::DenyRead),
    ];
    for (entries, action) in groups {
        for entry in entries {
            for path in paths(entry)? {
                actions.push((path, action));
            }
        }
    }
    Ok(actions)
}

/// Apply every change a policy implies to `sid`.
///
/// # Errors
///
/// Returns the operating system error when a path cannot be read or written,
/// and the same error as [`plan`] when a glob was not resolved.
pub fn apply(policy: &FilesystemPolicy, sid: &Sid) -> io::Result<()> {
    apply_actions(plan(policy)?, sid)
}

/// Apply only the write rules of a policy to `sid`.
///
/// The account-free sandbox runs under a write-restricted token, where only the
/// restricting groups decide writes. Its read rules cannot take effect there, so
/// this applies the write grants and denies and ignores the read entries.
///
/// # Errors
///
/// Returns the operating system error when a path cannot be read or written,
/// and the same error as [`plan`] when a glob was not resolved.
pub fn apply_writes(policy: &FilesystemPolicy, sid: &Sid) -> io::Result<()> {
    let writes = plan(policy)?
        .into_iter()
        .filter(|(_, action)| matches!(action, Action::GrantWrite | Action::DenyWrite))
        .collect();
    apply_actions(writes, sid)
}

/// Apply only the read rules of a policy to `sid`.
///
/// The elevated runner stamps write rules against a capability SID and read
/// rules against the sandbox account SID.
///
/// # Errors
///
/// Returns the operating system error when a path cannot be read or written,
/// and the same error as [`plan`] when a glob was not resolved.
pub fn apply_reads(policy: &FilesystemPolicy, sid: &Sid) -> io::Result<()> {
    let reads = plan(policy)?
        .into_iter()
        .filter(|(_, action)| matches!(action, Action::DenyRead | Action::GrantRead))
        .collect();
    apply_actions(reads, sid)
}

/// Apply access changes, skipping entries whose path no longer exists.
///
/// A path that is gone has nothing to grant or deny, so a stale policy entry
/// does not stop the run. Every other error still propagates.
fn apply_actions(actions: Vec<(PathBuf, Action)>, sid: &Sid) -> io::Result<()> {
    for (path, action) in actions {
        let result = if action.deny() {
            deny(&path, sid, action.rights())
        } else {
            grant(&path, sid, action.rights())
        };
        if let Err(error) = result {
            if error.kind() == io::ErrorKind::NotFound {
                continue;
            }
            return Err(error);
        }
    }
    Ok(())
}

fn paths(entry: &PathEntry) -> io::Result<Vec<PathBuf>> {
    match entry {
        PathEntry::Literal(path) => Ok(vec![path.clone()]),
        PathEntry::All => Ok(drive_roots()),
        PathEntry::Glob(pattern) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("a glob reached the backend unresolved: {pattern}"),
        )),
    }
}

fn drive_roots() -> Vec<PathBuf> {
    ('A'..='Z')
        .map(|letter| PathBuf::from(format!("{letter}:\\")))
        .filter(|root| root.exists())
        .collect()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{Action, apply, apply_writes, plan};
    use crate::acl::{Sid, contains};
    use mkbox_core::{FilesystemPolicy, PathEntry};

    fn policy(deny_read: &[&str], allow_write: &[&str], deny_write: &[&str]) -> FilesystemPolicy {
        let literal = |list: &[&str]| list.iter().map(|path| PathEntry::literal(*path)).collect();
        FilesystemPolicy {
            deny_read: literal(deny_read),
            allow_read: Vec::new(),
            allow_write: literal(allow_write),
            deny_write: literal(deny_write),
        }
    }

    #[test]
    fn a_plan_lists_each_entry_with_its_action() {
        let actions = plan(&policy(&["secret"], &["work"], &["work/.git"])).expect("plan");
        assert_eq!(
            actions,
            vec![
                (PathBuf::from("work"), Action::GrantWrite),
                (PathBuf::from("work/.git"), Action::DenyWrite),
                (PathBuf::from("secret"), Action::DenyRead),
            ]
        );
    }

    #[test]
    fn the_platform_root_expands_to_fixed_drives() {
        let policy = FilesystemPolicy {
            allow_write: vec![PathEntry::all()],
            ..FilesystemPolicy::default()
        };
        let actions = plan(&policy).expect("plan");
        assert!(
            actions
                .iter()
                .all(|(_, action)| *action == Action::GrantWrite)
        );
        assert!(
            actions
                .iter()
                .any(|(path, _)| path == &PathBuf::from("C:\\"))
        );
    }

    #[test]
    fn an_unresolved_glob_is_rejected() {
        let policy = FilesystemPolicy {
            deny_read: vec![PathEntry::glob("**/.env")],
            ..FilesystemPolicy::default()
        };
        let error = plan(&policy).expect_err("a glob should be rejected");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn applying_a_policy_stamps_the_allowed_and_denied_paths() {
        let sid = synthetic_sid();
        let root = tempdir();
        let work = root.join("work");
        let secret = root.join("secret.txt");
        std::fs::create_dir_all(&work).expect("work dir");
        std::fs::write(&secret, b"top secret").expect("secret file");
        let untouched = root.join("untouched.txt");
        std::fs::write(&untouched, b"public").expect("plain file");

        let filesystem = FilesystemPolicy {
            deny_read: vec![PathEntry::literal(&secret)],
            allow_write: vec![PathEntry::literal(&work)],
            ..FilesystemPolicy::default()
        };
        apply(&filesystem, &sid).expect("apply");

        assert!(contains(&work, &sid).expect("read work"));
        assert!(contains(&secret, &sid).expect("read secret"));
        assert!(!contains(&untouched, &sid).expect("read untouched"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn applying_a_policy_skips_missing_paths() {
        let sid = synthetic_sid();
        let root = tempdir();
        let filesystem = FilesystemPolicy {
            allow_write: vec![PathEntry::literal(root.join("missing-write"))],
            deny_write: vec![PathEntry::literal(root.join("missing-deny"))],
            deny_read: vec![PathEntry::literal(root.join("missing-read"))],
            ..FilesystemPolicy::default()
        };
        apply(&filesystem, &sid).expect("missing paths should be skipped");
        apply_writes(&filesystem, &sid).expect("missing paths should be skipped");
        let _ = std::fs::remove_dir_all(&root);
    }

    fn synthetic_sid() -> Sid {
        let sub = std::process::id().wrapping_mul(2_246_822_519);
        let mut bytes = vec![1u8, 1u8, 0, 0, 0, 0, 0, 5];
        bytes.extend_from_slice(&sub.to_le_bytes());
        Sid::from_bytes(bytes)
    }

    fn tempdir() -> PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let path = std::env::temp_dir().join(format!("mkbox-fs-{stamp}"));
        let _ = std::fs::create_dir_all(&path);
        path
    }
}
