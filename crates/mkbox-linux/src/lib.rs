//! The Linux backend for mkbox.

#![warn(missing_docs)]
//!
//! This crate builds the bubblewrap invocation that confines a process on
//! Linux. Seccomp and Landlock support live here too.

#[cfg(target_os = "linux")]
pub mod landlock;
#[cfg(target_os = "linux")]
mod seccomp;
#[cfg(target_os = "linux")]
pub use seccomp::apply_seccomp;

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use mkbox_core::{
    Command, FilesystemPolicy, PathEntry, PreparedCommand, Result, SandboxError, SandboxPolicy,
};

/// Options for building the bubblewrap invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BwrapOptions {
    /// The bubblewrap executable to run.
    pub bwrap: PathBuf,
    /// The hardening helper to run inside the sandbox, if it is installed.
    pub apply_helper: Option<PathBuf>,
    /// The mkbox executable used for the in-sandbox proxy relay.
    pub relay: Option<PathBuf>,
    /// The proxy socket to relay through, if network egress is allowed.
    pub proxy: Option<ProxySocket>,
    /// Whether the Landlock layer is applied inside the sandbox.
    pub landlock: bool,
    /// Whether the sandbox may create nested user namespaces.
    pub allow_nested_user_namespaces: bool,
}

/// A Unix socket the sandbox reaches its proxy through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxySocket {
    /// The socket path on the host.
    pub host_path: PathBuf,
    /// The path the socket is mounted at inside the sandbox.
    pub sandbox_path: String,
    /// The TCP port the in-sandbox relay listens on.
    pub port: u16,
}

impl Default for BwrapOptions {
    fn default() -> Self {
        Self {
            bwrap: PathBuf::from("bwrap"),
            apply_helper: None,
            relay: None,
            proxy: None,
            landlock: true,
            allow_nested_user_namespaces: false,
        }
    }
}

/// Find the hardening helper next to the running executable.
#[must_use]
pub fn locate_apply_helper() -> Option<PathBuf> {
    let executable = std::env::current_exe().ok()?;
    let candidate = executable.parent()?.join("mkbox-linux-apply");
    candidate.is_file().then_some(candidate)
}

/// Build the bubblewrap invocation that runs `command` under `policy`.
///
/// Reads are allowed everywhere by default and [`FilesystemPolicy::deny_read`]
/// removes paths. Writes are denied by default and
/// [`FilesystemPolicy::allow_write`] opens paths. Network is always isolated in
/// a new network namespace.
///
/// # Errors
///
/// Returns [`SandboxError::InvalidPolicy`] when an entry is still a glob and
/// [`SandboxError::Path`] when a denied path cannot be inspected.
pub fn prepare(
    policy: &SandboxPolicy,
    command: &Command,
    options: &BwrapOptions,
) -> Result<PreparedCommand> {
    let mut args = Vec::new();

    push_isolation(&mut args);
    push_root_mount(&mut args, &policy.filesystem);
    push2(&mut args, "--dev", "/dev");
    push2(&mut args, "--proc", "/proc");
    push_filesystem(&mut args, &policy.filesystem)?;
    if let Some(proxy) = &options.proxy {
        push_proxy(&mut args, proxy);
    }
    push_environment(&mut args, command);
    push_command(&mut args, command, &policy.filesystem, options);

    Ok(PreparedCommand {
        program: options.bwrap.clone(),
        args,
        env: Vec::new(),
        env_remove: Vec::new(),
        clear_env: false,
    })
}

fn push_environment(args: &mut Vec<String>, command: &Command) {
    if command.clear_env {
        args.push("--clearenv".to_owned());
    }
    for name in &command.env_remove {
        push2(args, "--unsetenv", name);
    }
    for (name, value) in &command.env {
        push2(args, "--setenv", name);
        args.push(value.clone());
    }
}

fn push_isolation(args: &mut Vec<String>) {
    args.push("--new-session".to_owned());
    args.push("--die-with-parent".to_owned());
    args.push("--unshare-user".to_owned());
    args.push("--unshare-pid".to_owned());
    args.push("--unshare-ipc".to_owned());
    args.push("--unshare-net".to_owned());
    push2(args, "--cap-drop", "ALL");
}

fn push_root_mount(args: &mut Vec<String>, filesystem: &FilesystemPolicy) {
    if has_full_write(filesystem) {
        push2(args, "--bind", "/");
        args.push("/".to_owned());
    } else {
        push2(args, "--ro-bind", "/");
        args.push("/".to_owned());
    }
}

fn push_filesystem(args: &mut Vec<String>, filesystem: &FilesystemPolicy) -> Result<()> {
    if !has_full_write(filesystem) {
        for entry in &filesystem.allow_write {
            push_bind_try(args, "--bind-try", entry)?;
        }
    }

    for entry in &filesystem.deny_write {
        if matches!(entry, PathEntry::All) {
            push2(args, "--ro-bind", "/");
            args.push("/".to_owned());
        } else {
            push_bind_try(args, "--ro-bind-try", entry)?;
        }
    }

    for entry in &filesystem.deny_read {
        if matches!(entry, PathEntry::All) {
            push2(args, "--tmpfs", "/");
        } else {
            push_read_deny(args, entry)?;
        }
    }

    for entry in &filesystem.allow_read {
        if matches!(entry, PathEntry::All) {
            push2(args, "--ro-bind", "/");
            args.push("/".to_owned());
        } else {
            push_bind_try(args, "--ro-bind-try", entry)?;
        }
    }

    Ok(())
}

fn push_read_deny(args: &mut Vec<String>, entry: &PathEntry) -> Result<()> {
    let Some(path) = entry_path(entry)? else {
        return Ok(());
    };
    match std::fs::metadata(&path) {
        Ok(metadata) if metadata.is_dir() => push2(args, "--tmpfs", &path_to_string(&path)),
        Ok(_) => {
            args.push("--ro-bind".to_owned());
            args.push("/dev/null".to_owned());
            args.push(path_to_string(&path));
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => {
            return Err(SandboxError::Path {
                path,
                reason: error.to_string(),
            });
        }
    }
    Ok(())
}

fn push_bind_try(args: &mut Vec<String>, flag: &str, entry: &PathEntry) -> Result<()> {
    let Some(path) = entry_path(entry)? else {
        return Ok(());
    };
    let value = path_to_string(&path);
    args.push(flag.to_owned());
    args.push(value.clone());
    args.push(value);
    Ok(())
}

fn push_proxy(args: &mut Vec<String>, proxy: &ProxySocket) {
    args.push("--bind".to_owned());
    args.push(path_to_string(&proxy.host_path));
    args.push(proxy.sandbox_path.clone());
    let url = format!("http://127.0.0.1:{}", proxy.port);
    for name in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        args.push("--setenv".to_owned());
        args.push(name.to_owned());
        args.push(url.clone());
    }
}

fn relay_script(proxy: &ProxySocket) -> String {
    format!(
        "\"$0\" --relay tcp-to-unix --relay-tcp 127.0.0.1:{} --relay-unix {} & sleep 0.2; exec \"$@\"",
        proxy.port, proxy.sandbox_path
    )
}

fn push_command(
    args: &mut Vec<String>,
    command: &Command,
    filesystem: &FilesystemPolicy,
    options: &BwrapOptions,
) {
    push2(args, "--chdir", &path_to_string(&command.cwd));
    args.push("--".to_owned());
    if let Some(helper) = &options.apply_helper {
        args.push(path_to_string(helper));
        if !options.landlock {
            args.push("--no-landlock".to_owned());
        }
        if options.allow_nested_user_namespaces {
            args.push("--allow-nested-namespaces".to_owned());
        }
        if options.proxy.is_some() {
            args.push("--proxy-routed".to_owned());
        }
        for entry in &filesystem.allow_write {
            match entry {
                PathEntry::All => push2(args, "--allow-write", "/"),
                PathEntry::Literal(path) => push2(args, "--allow-write", &path_to_string(path)),
                PathEntry::Glob(_) => {}
            }
        }
        args.push("--".to_owned());
    }
    if let Some(proxy) = &options.proxy {
        args.push("sh".to_owned());
        args.push("-c".to_owned());
        args.push(relay_script(proxy));
        args.push(
            options
                .relay
                .as_ref()
                .map_or_else(|| PathBuf::from("mkbox"), PathBuf::clone)
                .display()
                .to_string(),
        );
    }
    args.push(command.program.clone());
    args.extend(command.args.iter().cloned());
}

pub(crate) fn entry_path(entry: &PathEntry) -> Result<Option<PathBuf>> {
    match entry {
        PathEntry::All => Ok(None),
        PathEntry::Literal(path) => Ok(Some(path.clone())),
        PathEntry::Glob(pattern) => {
            if pattern.contains('*') || pattern.contains('?') || pattern.contains('[') {
                Err(SandboxError::InvalidPolicy(format!(
                    "the Linux backend needs expanded paths, but {pattern} is still a glob"
                )))
            } else {
                Ok(Some(PathBuf::from(pattern)))
            }
        }
    }
}

fn has_full_write(filesystem: &FilesystemPolicy) -> bool {
    filesystem
        .allow_write
        .iter()
        .any(|entry| matches!(entry, PathEntry::All))
}

fn push2(args: &mut Vec<String>, flag: &str, value: &str) {
    args.push(flag.to_owned());
    args.push(value.to_owned());
}

pub(crate) fn path_to_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::{BwrapOptions, prepare};
    use mkbox_core::{
        Command, FilesystemPolicy, NetworkPolicy, PathEntry, SandboxError, SandboxPolicy,
    };
    use std::path::PathBuf;

    fn command() -> Command {
        Command {
            program: "echo".to_owned(),
            args: vec!["hello".to_owned()],
            cwd: PathBuf::from("/work"),
            id: None,
            env: Vec::new(),
            env_remove: Vec::new(),
            clear_env: false,
        }
    }

    fn prepare_policy(policy: &SandboxPolicy) -> Vec<String> {
        prepare(policy, &command(), &BwrapOptions::default())
            .expect("prepare should succeed")
            .args
    }

    fn has_sequence(args: &[String], sequence: &[&str]) -> bool {
        position(args, sequence).is_some()
    }

    fn position(args: &[String], sequence: &[&str]) -> Option<usize> {
        args.windows(sequence.len()).position(|window| {
            window
                .iter()
                .zip(sequence)
                .all(|(left, right)| left == right)
        })
    }

    #[test]
    fn isolation_flags_are_present() {
        let args = prepare_policy(&SandboxPolicy::default());
        for flag in [
            "--new-session",
            "--die-with-parent",
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-net",
        ] {
            assert!(args.iter().any(|arg| arg == flag), "missing {flag}");
        }
        assert!(has_sequence(&args, &["--cap-drop", "ALL"]));
        assert!(has_sequence(&args, &["--ro-bind", "/", "/"]));
        assert!(has_sequence(&args, &["--dev", "/dev"]));
        assert!(has_sequence(&args, &["--proc", "/proc"]));
    }

    #[test]
    fn the_command_runs_last() {
        let args = prepare_policy(&SandboxPolicy::default());
        assert!(has_sequence(&args, &["--chdir", "/work"]));
        assert!(args.ends_with(&["--".to_owned(), "echo".to_owned(), "hello".to_owned()]));
    }

    #[test]
    fn an_allow_write_becomes_a_rw_bind() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().to_path_buf();
        let policy = SandboxPolicy {
            filesystem: FilesystemPolicy {
                allow_write: vec![PathEntry::Literal(path.clone())],
                ..FilesystemPolicy::default()
            },
            ..SandboxPolicy::default()
        };
        let args = prepare_policy(&policy);
        let text = path.to_string_lossy().into_owned();
        assert!(has_sequence(
            &args,
            &["--bind-try", text.as_str(), text.as_str()]
        ));
    }

    #[test]
    fn allow_write_all_uses_a_rw_root() {
        let policy = SandboxPolicy {
            filesystem: FilesystemPolicy {
                allow_write: vec![PathEntry::all()],
                ..FilesystemPolicy::default()
            },
            ..SandboxPolicy::default()
        };
        let args = prepare_policy(&policy);
        assert!(has_sequence(&args, &["--bind", "/", "/"]));
    }

    #[test]
    fn a_denied_directory_becomes_a_tmpfs() {
        let dir = tempfile::tempdir().expect("temp dir");
        let secret = dir.path().join("secrets");
        std::fs::create_dir(&secret).expect("create dir");
        let policy = SandboxPolicy {
            filesystem: FilesystemPolicy {
                deny_read: vec![PathEntry::Literal(secret.clone())],
                ..FilesystemPolicy::default()
            },
            ..SandboxPolicy::default()
        };
        let args = prepare_policy(&policy);
        let text = secret.to_string_lossy().into_owned();
        assert!(has_sequence(&args, &["--tmpfs", text.as_str()]));
    }

    #[test]
    fn a_denied_file_becomes_a_dev_null_bind() {
        let dir = tempfile::tempdir().expect("temp dir");
        let secret = dir.path().join("secret.txt");
        std::fs::write(&secret, "secret").expect("write file");
        let policy = SandboxPolicy {
            filesystem: FilesystemPolicy {
                deny_read: vec![PathEntry::Literal(secret.clone())],
                ..FilesystemPolicy::default()
            },
            ..SandboxPolicy::default()
        };
        let args = prepare_policy(&policy);
        let text = secret.to_string_lossy().into_owned();
        assert!(has_sequence(
            &args,
            &["--ro-bind", "/dev/null", text.as_str()]
        ));
    }

    #[test]
    fn a_missing_denied_path_is_skipped() {
        let dir = tempfile::tempdir().expect("temp dir");
        let missing = dir.path().join("not-there");
        let policy = SandboxPolicy {
            filesystem: FilesystemPolicy {
                deny_read: vec![PathEntry::Literal(missing.clone())],
                ..FilesystemPolicy::default()
            },
            ..SandboxPolicy::default()
        };
        let args = prepare_policy(&policy);
        let text = missing.to_string_lossy().into_owned();
        assert!(!args.iter().any(|arg| arg == &text));
    }

    #[test]
    fn a_deny_write_rebinds_read_only() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().to_path_buf();
        let policy = SandboxPolicy {
            filesystem: FilesystemPolicy {
                allow_write: vec![PathEntry::Literal(path.clone())],
                deny_write: vec![PathEntry::Literal(path.clone())],
                ..FilesystemPolicy::default()
            },
            ..SandboxPolicy::default()
        };
        let args = prepare_policy(&policy);
        let text = path.to_string_lossy().into_owned();
        assert!(has_sequence(
            &args,
            &["--bind-try", text.as_str(), text.as_str()]
        ));
        assert!(has_sequence(
            &args,
            &["--ro-bind-try", text.as_str(), text.as_str()]
        ));
    }

    #[test]
    fn a_glob_is_rejected_until_it_is_expanded() {
        let policy = SandboxPolicy {
            filesystem: FilesystemPolicy {
                deny_read: vec![PathEntry::glob("**/.env")],
                ..FilesystemPolicy::default()
            },
            network: NetworkPolicy::default(),
        };
        let error = prepare(&policy, &command(), &BwrapOptions::default())
            .expect_err("wildcard should fail");
        assert!(matches!(error, SandboxError::InvalidPolicy(_)));
    }

    #[test]
    fn a_read_deny_masks_after_a_write_allowed_parent() {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path().to_path_buf();
        let secret = root.join("secret.txt");
        std::fs::write(&secret, "secret").expect("write file");
        let policy = SandboxPolicy {
            filesystem: FilesystemPolicy {
                allow_write: vec![PathEntry::Literal(root.clone())],
                deny_read: vec![PathEntry::Literal(secret.clone())],
                ..FilesystemPolicy::default()
            },
            ..SandboxPolicy::default()
        };
        let args = prepare_policy(&policy);
        let root_text = root.to_string_lossy().into_owned();
        let secret_text = secret.to_string_lossy().into_owned();
        let bind = position(
            &args,
            &["--bind-try", root_text.as_str(), root_text.as_str()],
        )
        .expect("write bind should be present");
        let mask = position(&args, &["--ro-bind", "/dev/null", secret_text.as_str()])
            .expect("read mask should be present");
        assert!(bind < mask);
    }

    #[test]
    fn the_hardening_helper_is_used_when_present() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().to_path_buf();
        let policy = SandboxPolicy {
            filesystem: FilesystemPolicy {
                allow_write: vec![PathEntry::Literal(path.clone())],
                ..FilesystemPolicy::default()
            },
            ..SandboxPolicy::default()
        };
        let options = BwrapOptions {
            bwrap: PathBuf::from("bwrap"),
            apply_helper: Some(PathBuf::from("/usr/bin/mkbox-linux-apply")),
            proxy: None,
            ..BwrapOptions::default()
        };
        let prepared = prepare(&policy, &command(), &options).expect("prepare should succeed");
        let text = path.to_string_lossy().into_owned();
        assert!(has_sequence(
            &prepared.args,
            &[
                "--",
                "/usr/bin/mkbox-linux-apply",
                "--allow-write",
                text.as_str(),
                "--",
                "echo",
                "hello",
            ],
        ));
    }

    #[test]
    fn hardening_flags_follow_the_options() {
        let options = BwrapOptions {
            apply_helper: Some(PathBuf::from("/usr/bin/mkbox-linux-apply")),
            landlock: false,
            allow_nested_user_namespaces: true,
            ..BwrapOptions::default()
        };
        let prepared = prepare(&SandboxPolicy::default(), &command(), &options)
            .expect("prepare should succeed");
        assert!(has_sequence(
            &prepared.args,
            &[
                "/usr/bin/mkbox-linux-apply",
                "--no-landlock",
                "--allow-nested-namespaces",
                "--",
            ],
        ));
    }

    #[test]
    fn a_proxy_mounts_the_socket_and_wraps_the_command() {
        let options = BwrapOptions {
            bwrap: PathBuf::from("bwrap"),
            apply_helper: None,
            relay: Some(PathBuf::from("/opt/mkbox/bin/mkbox")),
            proxy: Some(super::ProxySocket {
                host_path: PathBuf::from("/tmp/proxy.sock"),
                sandbox_path: "/dev/mkbox-proxy.sock".to_owned(),
                port: 3128,
            }),
            ..BwrapOptions::default()
        };
        let prepared = prepare(&SandboxPolicy::default(), &command(), &options)
            .expect("prepare should succeed");
        assert!(has_sequence(
            &prepared.args,
            &["--bind", "/tmp/proxy.sock", "/dev/mkbox-proxy.sock"]
        ));
        assert!(has_sequence(
            &prepared.args,
            &["--setenv", "HTTPS_PROXY", "http://127.0.0.1:3128"]
        ));
        assert!(has_sequence(&prepared.args, &["sh", "-c"]));
        let script = prepared
            .args
            .iter()
            .find(|arg| arg.contains("--relay tcp-to-unix"))
            .expect("relay script");
        assert!(!script.contains("socat"));
        assert!(has_sequence(
            &prepared.args,
            &["/opt/mkbox/bin/mkbox", "echo", "hello"]
        ));
    }

    #[test]
    fn environment_entries_become_bwrap_arguments() {
        let mut command = command();
        command.clear_env = true;
        command.env_remove = vec!["SECRET".to_owned()];
        command.env = vec![("HOME".to_owned(), "/work".to_owned())];
        let prepared = prepare(
            &SandboxPolicy::default(),
            &command,
            &BwrapOptions::default(),
        )
        .expect("prepare should succeed");
        assert!(has_sequence(&prepared.args, &["--clearenv"]));
        assert!(has_sequence(&prepared.args, &["--unsetenv", "SECRET"]));
        assert!(has_sequence(&prepared.args, &["--setenv", "HOME", "/work"]));
    }
}
