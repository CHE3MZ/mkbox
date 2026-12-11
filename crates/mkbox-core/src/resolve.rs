//! Resolve policy paths before a backend mounts them.

use std::path::{Path, PathBuf};

use crate::error::{Result, SandboxError};
use crate::policy::{FilesystemPolicy, PathEntry, SandboxPolicy};

/// The directories a path entry resolves against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveContext {
    /// The sandbox working directory, used for relative entries.
    pub workdir: PathBuf,
    /// The user's home directory, used for entries that start with `~`.
    pub home: Option<PathBuf>,
}

impl ResolveContext {
    /// Build a context for `workdir`, reading the home directory from the
    /// environment.
    #[must_use]
    pub fn new(workdir: PathBuf) -> Self {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from);
        Self { workdir, home }
    }
}

/// Resolve a policy so every filesystem entry is a concrete path or the
/// platform root. Glob entries expand to the paths that exist now.
///
/// # Errors
///
/// Returns [`SandboxError::InvalidPolicy`] for a bad glob or a `~` entry with
/// no home directory, and [`SandboxError::Path`] when a glob cannot be walked.
pub fn resolve_policy(policy: &SandboxPolicy, context: &ResolveContext) -> Result<SandboxPolicy> {
    Ok(SandboxPolicy {
        filesystem: resolve_filesystem(&policy.filesystem, context)?,
        network: policy.network.clone(),
    })
}

/// Resolve the filesystem block of a policy.
///
/// # Errors
///
/// Returns the same errors as [`resolve_policy`].
pub fn resolve_filesystem(
    policy: &FilesystemPolicy,
    context: &ResolveContext,
) -> Result<FilesystemPolicy> {
    Ok(FilesystemPolicy {
        deny_read: resolve_entries(&policy.deny_read, context)?,
        allow_read: resolve_entries(&policy.allow_read, context)?,
        allow_write: resolve_entries(&policy.allow_write, context)?,
        deny_write: resolve_entries(&policy.deny_write, context)?,
    })
}

fn resolve_entries(entries: &[PathEntry], context: &ResolveContext) -> Result<Vec<PathEntry>> {
    let mut resolved = Vec::new();
    for entry in entries {
        resolved.extend(resolve_entry(entry, context)?);
    }
    Ok(resolved)
}

fn resolve_entry(entry: &PathEntry, context: &ResolveContext) -> Result<Vec<PathEntry>> {
    match entry {
        PathEntry::All => Ok(vec![PathEntry::All]),
        PathEntry::Literal(path) => Ok(vec![PathEntry::Literal(absolutize(
            expand_home(path, context)?,
            context,
        ))]),
        PathEntry::Glob(pattern) if has_wildcard(pattern) => {
            let path = absolutize(expand_home(Path::new(pattern), context)?, context);
            let pattern = path.to_string_lossy().into_owned();
            let paths = glob::glob(pattern.as_str()).map_err(|error| {
                SandboxError::InvalidPolicy(format!("invalid glob {pattern}: {error}"))
            })?;
            let mut resolved = Vec::new();
            for path in paths {
                match path {
                    Ok(path) => resolved.push(PathEntry::Literal(path)),
                    Err(error) => {
                        return Err(SandboxError::Path {
                            path: error.path().to_path_buf(),
                            reason: error.error().to_string(),
                        });
                    }
                }
            }
            Ok(resolved)
        }
        PathEntry::Glob(pattern) => Ok(vec![PathEntry::Literal(absolutize(
            expand_home(Path::new(pattern), context)?,
            context,
        ))]),
    }
}

fn expand_home(path: &Path, context: &ResolveContext) -> Result<PathBuf> {
    if let Ok(rest) = path.strip_prefix("~") {
        let home = context.home.as_ref().ok_or_else(|| {
            SandboxError::InvalidPolicy("cannot expand ~ without a home directory".to_owned())
        })?;
        Ok(home.join(rest))
    } else {
        Ok(path.to_path_buf())
    }
}

fn absolutize(path: PathBuf, context: &ResolveContext) -> PathBuf {
    if path.is_absolute() {
        path
    } else if path == Path::new(".") {
        context.workdir.clone()
    } else {
        context.workdir.join(path)
    }
}

fn has_wildcard(pattern: &str) -> bool {
    pattern.contains('*') || pattern.contains('?') || pattern.contains('[')
}

#[cfg(test)]
mod tests {
    use super::{ResolveContext, resolve_filesystem};
    use crate::policy::{FilesystemPolicy, PathEntry};
    use std::path::PathBuf;

    fn context(workdir: &str, home: Option<&str>) -> ResolveContext {
        ResolveContext {
            workdir: PathBuf::from(workdir),
            home: home.map(PathBuf::from),
        }
    }

    #[test]
    fn a_tilde_path_expands_to_the_home() {
        let context = context("/work", Some("/home/user"));
        let policy = FilesystemPolicy {
            deny_read: vec![PathEntry::literal("~/.ssh")],
            ..FilesystemPolicy::default()
        };
        let resolved = resolve_filesystem(&policy, &context).expect("resolve should succeed");
        assert_eq!(
            resolved.deny_read,
            vec![PathEntry::Literal(PathBuf::from("/home/user/.ssh"))]
        );
    }

    #[test]
    fn a_tilde_path_without_a_home_is_rejected() {
        let context = context("/work", None);
        let policy = FilesystemPolicy {
            deny_read: vec![PathEntry::literal("~/x")],
            ..FilesystemPolicy::default()
        };
        assert!(resolve_filesystem(&policy, &context).is_err());
    }

    #[test]
    fn a_relative_path_resolves_against_the_workdir() {
        let context = context("/work", None);
        let policy = FilesystemPolicy {
            allow_write: vec![PathEntry::literal("src")],
            ..FilesystemPolicy::default()
        };
        let resolved = resolve_filesystem(&policy, &context).expect("resolve should succeed");
        assert_eq!(
            resolved.allow_write,
            vec![PathEntry::Literal(PathBuf::from("/work/src"))]
        );
    }

    #[test]
    fn a_dot_path_is_the_workdir() {
        let context = context("/work", None);
        let policy = FilesystemPolicy {
            allow_write: vec![PathEntry::glob(".")],
            ..FilesystemPolicy::default()
        };
        let resolved = resolve_filesystem(&policy, &context).expect("resolve should succeed");
        assert_eq!(
            resolved.allow_write,
            vec![PathEntry::Literal(PathBuf::from("/work"))]
        );
    }

    #[test]
    fn the_platform_root_is_kept() {
        let context = context("/work", None);
        let policy = FilesystemPolicy {
            allow_write: vec![PathEntry::all()],
            ..FilesystemPolicy::default()
        };
        let resolved = resolve_filesystem(&policy, &context).expect("resolve should succeed");
        assert_eq!(resolved.allow_write, vec![PathEntry::All]);
    }

    #[cfg(unix)]
    #[test]
    fn a_glob_expands_to_the_files_that_exist() {
        let root = tempfile::tempdir().expect("temp dir");
        let workdir = root.path().join("work");
        std::fs::create_dir_all(workdir.join("a")).expect("create dir");
        std::fs::create_dir_all(workdir.join("b")).expect("create dir");
        std::fs::write(workdir.join("a/.env"), "").expect("write file");
        std::fs::write(workdir.join("b/.env"), "").expect("write file");

        let context = ResolveContext {
            workdir: workdir.clone(),
            home: None,
        };
        let policy = FilesystemPolicy {
            deny_read: vec![PathEntry::glob("**/.env")],
            ..FilesystemPolicy::default()
        };
        let resolved = resolve_filesystem(&policy, &context).expect("resolve should succeed");
        assert_eq!(resolved.deny_read.len(), 2);
        assert!(
            resolved.deny_read.iter().all(|entry| {
                matches!(entry, PathEntry::Literal(path) if path.ends_with(".env"))
            })
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_glob_with_no_match_resolves_to_nothing() {
        let root = tempfile::tempdir().expect("temp dir");
        let context = ResolveContext {
            workdir: root.path().to_path_buf(),
            home: None,
        };
        let policy = FilesystemPolicy {
            deny_read: vec![PathEntry::glob("**/*.nomatch")],
            ..FilesystemPolicy::default()
        };
        let resolved = resolve_filesystem(&policy, &context).expect("resolve should succeed");
        assert_eq!(resolved.deny_read, Vec::<PathEntry>::new());
    }

    #[test]
    fn a_glob_matches_a_file_at_the_top_level() {
        let root = tempfile::tempdir().expect("temp dir");
        std::fs::write(root.path().join(".env"), "").expect("write file");
        let context = ResolveContext {
            workdir: root.path().to_path_buf(),
            home: None,
        };
        let policy = FilesystemPolicy {
            deny_read: vec![PathEntry::glob("**/.env")],
            ..FilesystemPolicy::default()
        };
        let resolved = resolve_filesystem(&policy, &context).expect("resolve should succeed");
        assert_eq!(resolved.deny_read.len(), 1);
    }

    #[test]
    fn a_root_entry_stays_the_root() {
        let policy = FilesystemPolicy {
            allow_write: vec![PathEntry::all()],
            ..FilesystemPolicy::default()
        };
        let resolved = resolve_filesystem(&policy, &context("/work", None)).expect("resolve");
        assert_eq!(resolved.allow_write, vec![PathEntry::All]);
    }

    #[test]
    fn a_dot_literal_resolves_to_the_workdir() {
        let policy = FilesystemPolicy {
            allow_write: vec![PathEntry::literal(".")],
            ..FilesystemPolicy::default()
        };
        let resolved = resolve_filesystem(&policy, &context("/work", None)).expect("resolve");
        assert_eq!(resolved.allow_write, vec![PathEntry::literal("/work")]);
    }

    #[test]
    fn a_relative_literal_joins_the_workdir() {
        let policy = FilesystemPolicy {
            allow_write: vec![PathEntry::literal("sub/dir")],
            ..FilesystemPolicy::default()
        };
        let resolved = resolve_filesystem(&policy, &context("/work", None)).expect("resolve");
        assert_eq!(
            resolved.allow_write,
            vec![PathEntry::literal(PathBuf::from("/work").join("sub/dir"))]
        );
    }

    #[test]
    fn a_tilde_expands_to_the_home() {
        let policy = FilesystemPolicy {
            deny_read: vec![PathEntry::literal("~/.ssh")],
            ..FilesystemPolicy::default()
        };
        let resolved =
            resolve_filesystem(&policy, &context("/work", Some("/home/u"))).expect("resolve");
        assert_eq!(
            resolved.deny_read,
            vec![PathEntry::literal(PathBuf::from("/home/u").join(".ssh"))]
        );
    }

    #[test]
    fn a_tilde_without_a_home_is_rejected() {
        let policy = FilesystemPolicy {
            deny_read: vec![PathEntry::literal("~/.ssh")],
            ..FilesystemPolicy::default()
        };
        assert!(resolve_filesystem(&policy, &context("/work", None)).is_err());
    }

    #[test]
    fn a_pattern_without_a_wildcard_is_taken_literally() {
        let policy = FilesystemPolicy {
            deny_read: vec![PathEntry::glob("sub/dir")],
            ..FilesystemPolicy::default()
        };
        let resolved = resolve_filesystem(&policy, &context("/work", None)).expect("resolve");
        assert_eq!(
            resolved.deny_read,
            vec![PathEntry::literal(PathBuf::from("/work").join("sub/dir"))]
        );
    }

    #[test]
    fn a_bad_glob_is_rejected() {
        let policy = FilesystemPolicy {
            deny_read: vec![PathEntry::glob("[")],
            ..FilesystemPolicy::default()
        };
        assert!(resolve_filesystem(&policy, &context("/work", None)).is_err());
    }
}
