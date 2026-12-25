//! The macOS backend for mkbox.

#![warn(missing_docs)]
//!
//! This crate turns a policy into a Seatbelt profile and builds the
//! `/usr/bin/sandbox-exec` invocation that applies it. It uses the launcher
//! rather than linking the system sandbox, so it needs no unsafe code.

use std::path::{Path, PathBuf};

use mkbox_core::{
    Command, MacosOptions, PathEntry, PreparedCommand, Result, SandboxError, SandboxPolicy,
};

/// The macOS launcher that applies a Seatbelt profile.
pub const SEATBELT_EXECUTABLE: &str = "/usr/bin/sandbox-exec";

/// Build the `sandbox-exec` invocation that runs `command` under `policy`.
///
/// The policy must already be resolved, so its filesystem entries are concrete
/// paths or the platform root. When `proxy_port` is set, the profile allows
/// outbound connections to that loopback port and the proxy environment
/// variables point at it.
///
/// # Errors
///
/// Returns [`SandboxError::InvalidPolicy`] when a filesystem entry is still a
/// glob.
pub fn prepare(
    policy: &SandboxPolicy,
    command: &Command,
    proxy_port: Option<u16>,
    options: &MacosOptions,
) -> Result<PreparedCommand> {
    ensure_resolved(policy)?;
    let mut args = vec![
        "-p".to_owned(),
        build_profile(policy, proxy_port, options),
        "--".to_owned(),
        command.program.clone(),
    ];
    args.extend(command.args.iter().cloned());
    let mut env = proxy_port.map(proxy_env).unwrap_or_default();
    env.extend(command.env.iter().cloned());
    Ok(PreparedCommand {
        program: PathBuf::from(SEATBELT_EXECUTABLE),
        args,
        env,
        env_remove: command.env_remove.clone(),
        clear_env: command.clear_env,
    })
}

fn proxy_env(port: u16) -> Vec<(String, String)> {
    let url = format!("http://127.0.0.1:{port}");
    [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ]
    .iter()
    .map(|name| ((*name).to_owned(), url.clone()))
    .collect()
}

fn ensure_resolved(policy: &SandboxPolicy) -> Result<()> {
    let filesystem = &policy.filesystem;
    for entry in filesystem
        .deny_read
        .iter()
        .chain(&filesystem.allow_read)
        .chain(&filesystem.allow_write)
        .chain(&filesystem.deny_write)
    {
        if matches!(entry, PathEntry::Glob(_)) {
            return Err(SandboxError::InvalidPolicy(
                "the macOS backend needs resolved paths; expand globs first".to_owned(),
            ));
        }
    }
    Ok(())
}

fn build_profile(
    policy: &SandboxPolicy,
    proxy_port: Option<u16>,
    options: &MacosOptions,
) -> String {
    let filesystem = &policy.filesystem;
    let mut lines = vec![
        "(version 1)".to_owned(),
        "(deny default)".to_owned(),
        "(allow process-exec)".to_owned(),
        "(allow process-fork)".to_owned(),
        "(allow signal (target self))".to_owned(),
        "(allow sysctl-read)".to_owned(),
    ];

    if options.allow_apple_events {
        lines.push("(allow appleevent-send)".to_owned());
    }
    for service in &options.allow_mach_lookup {
        lines.push(format!(
            "(allow mach-lookup (global-name {}))",
            sbpl_string(Path::new(service))
        ));
    }

    if filesystem
        .deny_read
        .iter()
        .any(|entry| matches!(entry, PathEntry::All))
    {
        lines.push("(deny file-read*)".to_owned());
    } else {
        lines.push("(allow file-read*)".to_owned());
    }
    push_subpaths(&mut lines, "deny file-read*", &filesystem.deny_read);
    push_subpaths(&mut lines, "allow file-read*", &filesystem.allow_read);
    push_subpaths(&mut lines, "allow file-write*", &filesystem.allow_write);
    push_subpaths(&mut lines, "deny file-write*", &filesystem.deny_write);
    push_network(&mut lines, policy, proxy_port);

    lines.join("\n")
}

fn push_network(lines: &mut Vec<String>, policy: &SandboxPolicy, proxy_port: Option<u16>) {
    if policy.network.allow_local_binding {
        lines.push("(allow network-bind (local ip \"*:*\"))".to_owned());
        lines.push("(allow network-inbound (local ip \"*:*\"))".to_owned());
        lines.push("(allow network-outbound (remote ip \"localhost:*\"))".to_owned());
    } else if let Some(port) = proxy_port {
        lines.push(format!(
            "(allow network-outbound (remote ip \"localhost:{port}\"))"
        ));
    }
}

fn push_subpaths(lines: &mut Vec<String>, rule: &str, entries: &[PathEntry]) {
    for entry in entries {
        match entry {
            PathEntry::All => lines.push(format!("({rule})")),
            PathEntry::Literal(path) => {
                // Seatbelt matches the real path, so a path the caller reached
                // through a symlink (macOS `/var` is a link to `/private/var`)
                // must be written in its canonical form.
                let resolved = path.canonicalize().unwrap_or_else(|_| path.clone());
                lines.push(format!("({rule} (subpath {}))", sbpl_string(&resolved)));
            }
            PathEntry::Glob(_) => {}
        }
    }
}

fn sbpl_string(path: &Path) -> String {
    let mut quoted = String::from('"');
    for character in path.to_string_lossy().chars() {
        match character {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            other => quoted.push(other),
        }
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use super::{SEATBELT_EXECUTABLE, prepare};
    use mkbox_core::{
        Command, FilesystemPolicy, MacosOptions, PathEntry, SandboxError, SandboxPolicy,
    };
    use std::path::PathBuf;

    fn command() -> Command {
        Command {
            program: "echo".to_owned(),
            args: vec!["hi".to_owned()],
            cwd: PathBuf::from("/work"),
            id: None,
            env: Vec::new(),
            env_remove: Vec::new(),
            clear_env: false,
        }
    }

    fn prepared(policy: &SandboxPolicy) -> mkbox_core::PreparedCommand {
        prepare(policy, &command(), None, &MacosOptions::default()).expect("prepare should succeed")
    }

    fn profile(policy: &SandboxPolicy) -> String {
        let args = prepared(policy).args;
        assert_eq!(args[0], "-p");
        assert_eq!(args[2], "--");
        args[1].clone()
    }

    fn with_filesystem(filesystem: FilesystemPolicy) -> SandboxPolicy {
        SandboxPolicy {
            filesystem,
            ..SandboxPolicy::default()
        }
    }

    #[test]
    fn the_launcher_runs_the_command() {
        let prepared = prepared(&SandboxPolicy::default());
        assert_eq!(prepared.program, PathBuf::from(SEATBELT_EXECUTABLE));
        assert_eq!(prepared.args[0], "-p");
        assert_eq!(prepared.args[2], "--");
        assert_eq!(prepared.args[3], "echo");
        assert_eq!(prepared.args[4], "hi");
    }

    #[test]
    fn reads_are_allowed_by_default() {
        let profile = profile(&SandboxPolicy::default());
        assert!(profile.contains("(deny default)"));
        assert!(profile.contains("(allow file-read*)"));
        assert!(profile.contains("(allow process-exec)"));
    }

    #[test]
    fn a_denied_path_is_marked_in_the_profile() {
        let policy = with_filesystem(FilesystemPolicy {
            deny_read: vec![PathEntry::literal("/secret")],
            ..FilesystemPolicy::default()
        });
        let profile = profile(&policy);
        assert!(profile.contains("(deny file-read* (subpath \"/secret\"))"));
    }

    #[test]
    fn an_allowed_write_is_marked_in_the_profile() {
        let policy = with_filesystem(FilesystemPolicy {
            allow_write: vec![PathEntry::literal("/work")],
            ..FilesystemPolicy::default()
        });
        let profile = profile(&policy);
        assert!(profile.contains("(allow file-write* (subpath \"/work\"))"));
    }

    #[test]
    fn writes_are_denied_by_default() {
        let profile = profile(&SandboxPolicy::default());
        assert!(!profile.contains("(allow file-write*"));
    }

    #[test]
    fn a_deny_write_comes_after_the_allow() {
        let policy = with_filesystem(FilesystemPolicy {
            allow_write: vec![PathEntry::literal("/work")],
            deny_write: vec![PathEntry::literal("/work/secret")],
            ..FilesystemPolicy::default()
        });
        let profile = profile(&policy);
        let allow = profile
            .find("(allow file-write*")
            .expect("allow should be present");
        let deny = profile
            .find("(deny file-write*")
            .expect("deny should be present");
        assert!(allow < deny);
    }

    #[test]
    fn a_deny_all_reads_replaces_the_blanket_allow() {
        let policy = with_filesystem(FilesystemPolicy {
            deny_read: vec![PathEntry::all()],
            ..FilesystemPolicy::default()
        });
        let profile = profile(&policy);
        assert!(profile.contains("(deny file-read*)"));
        assert!(!profile.contains("(allow file-read*)"));
    }

    #[test]
    fn an_allow_all_write_opens_writes() {
        let policy = with_filesystem(FilesystemPolicy {
            allow_write: vec![PathEntry::all()],
            ..FilesystemPolicy::default()
        });
        let profile = profile(&policy);
        assert!(profile.contains("(allow file-write*)"));
    }

    #[test]
    fn paths_are_quoted_for_the_profile() {
        let policy = with_filesystem(FilesystemPolicy {
            deny_read: vec![PathEntry::literal("/a\"b")],
            ..FilesystemPolicy::default()
        });
        let profile = profile(&policy);
        assert!(profile.contains(r#""/a\"b""#));
    }

    #[test]
    fn an_unresolved_glob_is_rejected() {
        let policy = with_filesystem(FilesystemPolicy {
            deny_read: vec![PathEntry::glob("**/.env")],
            ..FilesystemPolicy::default()
        });
        let error = prepare(&policy, &command(), None, &MacosOptions::default())
            .expect_err("glob should be rejected");
        assert!(matches!(error, SandboxError::InvalidPolicy(_)));
    }

    #[test]
    fn a_proxy_allows_only_its_loopback_port() {
        let prepared = prepare(
            &SandboxPolicy::default(),
            &command(),
            Some(3128),
            &MacosOptions::default(),
        )
        .expect("prepare should succeed");
        let profile = &prepared.args[1];
        assert!(profile.contains("(allow network-outbound (remote ip \"localhost:3128\"))"));
        assert!(!profile.contains("network-bind"));
        assert!(
            prepared
                .env
                .iter()
                .any(|(name, value)| name == "HTTPS_PROXY" && value == "http://127.0.0.1:3128")
        );
    }

    #[test]
    fn tuning_allows_apple_events_and_mach_lookups() {
        let options = MacosOptions {
            allow_apple_events: true,
            allow_mach_lookup: vec!["com.apple.system.logger".to_owned()],
        };
        let prepared = prepare(&SandboxPolicy::default(), &command(), None, &options)
            .expect("prepare should succeed");
        let profile = &prepared.args[1];
        assert!(profile.contains("(allow appleevent-send)"));
        assert!(profile.contains("(allow mach-lookup (global-name \"com.apple.system.logger\"))"));
    }

    #[test]
    fn without_a_proxy_network_is_denied() {
        let profile = profile(&SandboxPolicy::default());
        assert!(!profile.contains("network-outbound"));
    }

    #[test]
    fn local_binding_opens_loopback() {
        let policy = SandboxPolicy {
            network: mkbox_core::NetworkPolicy {
                allow_local_binding: true,
                ..mkbox_core::NetworkPolicy::default()
            },
            ..SandboxPolicy::default()
        };
        let profile = profile(&policy);
        assert!(profile.contains("(allow network-bind (local ip \"*:*\"))"));
        assert!(profile.contains("(allow network-outbound (remote ip \"localhost:*\"))"));
    }
}
