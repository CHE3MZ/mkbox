//! Apply Landlock and seccomp without namespaces or external binaries.
//!
//! This is the fallback Linux backend for hosts where bubblewrap is not
//! installed. Landlock closes writes everywhere except the paths named by the
//! policy, and on Linux 6.7 or newer it also blocks TCP connections outside the
//! local proxy port. It cannot deny reads or create namespaces, so the caller
//! reports those as degraded guarantees.

use std::path::PathBuf;

use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, PathBeneath, PathFd,
    Ruleset, RulesetAttr, RulesetCreatedAttr,
};

/// The ABI to require for the filesystem rules.
///
/// The crate's best-effort compatibility mode raises this to whatever the
/// running kernel supports. Requiring V1 keeps older kernels working.
const MIN_ABI: ABI = ABI::V1;

/// Whether the running kernel supports Landlock.
#[must_use]
pub fn supported() -> bool {
    Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(MIN_ABI))
        .and_then(Ruleset::create)
        .is_ok()
}

/// Whether the running kernel supports Landlock TCP connect rules.
#[must_use]
fn supports_tcp_connect() -> bool {
    Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessNet::ConnectTcp)
        .and_then(Ruleset::create)
        .is_ok()
}

/// Apply the Landlock ruleset and the seccomp filter to the current process.
///
/// The caller should exec the target command afterwards. Landlock sets
/// `no_new_privs`, so the child cannot lift the restriction.
///
/// # Errors
///
/// Returns the reason when the ruleset or seccomp filter cannot be applied.
pub fn apply(
    allow_write: &[PathBuf],
    proxy_port: Option<u16>,
    allow_nested_namespaces: bool,
) -> Result<(), String> {
    let write_access = AccessFs::from_write(MIN_ABI);
    let use_net = proxy_port.is_some() && supports_tcp_connect();
    let mut ruleset = Ruleset::default()
        .handle_access(write_access)
        .map_err(|error| error.to_string())?;
    if use_net {
        ruleset = ruleset
            .handle_access(AccessNet::ConnectTcp)
            .map_err(|error| error.to_string())?;
    }
    let mut ruleset = ruleset.create().map_err(|error| error.to_string())?;

    for path in allow_write {
        let fd = PathFd::new(path).map_err(|error| format!("{}: {error}", path.display()))?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, write_access))
            .map_err(|error| error.to_string())?;
    }

    if let (Some(port), true) = (proxy_port, use_net) {
        let port = NetPort::new(port, AccessNet::ConnectTcp);
        ruleset = ruleset.add_rule(port).map_err(|error| error.to_string())?;
    }

    ruleset.restrict_self().map_err(|error| error.to_string())?;
    crate::apply_seccomp(allow_nested_namespaces, proxy_port.is_some())
}

/// Build a prepared command that runs `program` under Landlock.
///
/// The command invokes `mkbox --landlock-apply`, which applies the ruleset and
/// seccomp filter before exec'ing the target. No helper binary is needed.
///
/// # Errors
///
/// Returns [`mkbox_core::SandboxError::InvalidPolicy`] when a policy entry is
/// still a glob, or [`mkbox_core::SandboxError::Path`] when a path cannot be
/// inspected.
pub fn prepare(
    policy: &mkbox_core::SandboxPolicy,
    command: &mkbox_core::Command,
    self_exe: &std::path::Path,
    proxy_port: Option<u16>,
    allow_nested_namespaces: bool,
) -> mkbox_core::Result<mkbox_core::PreparedCommand> {
    let mut args = vec!["--landlock-apply".to_owned()];
    for entry in &policy.filesystem.allow_write {
        let Some(path) = crate::entry_path(entry)? else {
            continue;
        };
        args.push("--allow-write".to_owned());
        args.push(crate::path_to_string(&path));
    }
    if let Some(port) = proxy_port {
        args.push("--proxy-port".to_owned());
        args.push(port.to_string());
    }
    if allow_nested_namespaces {
        args.push("--allow-nested-namespaces".to_owned());
    }
    args.push("--".to_owned());
    args.push(command.program.clone());
    args.extend(command.args.iter().cloned());

    let mut env = command.env.clone();
    if let Some(port) = proxy_port {
        let url = format!("http://127.0.0.1:{port}");
        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            env.push((key.to_owned(), url.clone()));
        }
    }

    Ok(mkbox_core::PreparedCommand {
        program: self_exe.to_path_buf(),
        args,
        env,
        env_remove: command.env_remove.clone(),
        clear_env: command.clear_env,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        PathBeneath, PathFd, Ruleset, RulesetAttr as _, RulesetCreatedAttr as _, supported,
    };

    #[test]
    fn a_ruleset_covers_a_single_allow_path() {
        if !supported() {
            return;
        }
        let write = landlock::AccessFs::from_write(super::MIN_ABI);
        let dir = tempfile::tempdir().expect("temp dir");
        let ruleset = Ruleset::default()
            .handle_access(write)
            .expect("handle write")
            .create()
            .expect("create ruleset");
        let fd = PathFd::new(dir.path()).expect("open dir");
        ruleset
            .add_rule(PathBeneath::new(fd, write))
            .expect("add rule");
    }

    #[test]
    fn a_prepared_command_carries_the_allow_paths_and_proxy_port() {
        use mkbox_core::{Command, PathEntry, SandboxPolicy};

        let mut policy = SandboxPolicy::default();
        policy.filesystem.allow_write = vec![PathEntry::literal("/tmp/mkbox-allow")];
        let command = Command::new("/bin/echo");
        let prepared = super::prepare(
            &policy,
            &command,
            std::path::Path::new("/usr/bin/mkbox"),
            Some(3128),
            true,
        )
        .expect("prepare should succeed");

        assert_eq!(prepared.program, std::path::Path::new("/usr/bin/mkbox"));
        assert_eq!(
            prepared.args,
            vec![
                "--landlock-apply".to_owned(),
                "--allow-write".to_owned(),
                "/tmp/mkbox-allow".to_owned(),
                "--proxy-port".to_owned(),
                "3128".to_owned(),
                "--allow-nested-namespaces".to_owned(),
                "--".to_owned(),
                "/bin/echo".to_owned(),
            ]
        );
        assert!(
            prepared
                .env
                .iter()
                .any(|(key, value)| key == "HTTP_PROXY" && value == "http://127.0.0.1:3128")
        );
    }
}
