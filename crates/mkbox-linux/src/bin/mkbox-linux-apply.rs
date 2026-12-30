//! Apply Landlock and seccomp, then exec a command.
//!
//! The bubblewrap backend runs this inside the sandbox so the hardening runs
//! after the mounts are in place. Arguments are `--allow-write PATH` repeated,
//! then `--`, then the command and its arguments.

#[cfg(target_os = "linux")]
mod linux {
    use std::os::unix::process::CommandExt;
    use std::path::PathBuf;

    use landlock::{ABI, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr};

    pub fn run() -> Result<(), String> {
        let options = parse(std::env::args().skip(1))?;
        if options.landlock {
            apply_landlock(&options.allow_write)?;
        }
        mkbox_linux::apply_seccomp(options.allow_nested_namespaces, options.proxy_routed)?;
        exec(&options.command)
    }

    struct Options {
        allow_write: Vec<PathBuf>,
        command: Vec<String>,
        landlock: bool,
        allow_nested_namespaces: bool,
        proxy_routed: bool,
    }

    fn parse(arguments: impl Iterator<Item = String>) -> Result<Options, String> {
        let mut options = Options {
            allow_write: Vec::new(),
            command: Vec::new(),
            landlock: true,
            allow_nested_namespaces: false,
            proxy_routed: false,
        };
        let mut arguments = arguments;
        while let Some(argument) = arguments.next() {
            match argument.as_str() {
                "--allow-write" => {
                    let path = arguments
                        .next()
                        .ok_or_else(|| "--allow-write needs a path".to_owned())?;
                    options.allow_write.push(PathBuf::from(path));
                }
                "--no-landlock" => options.landlock = false,
                "--allow-nested-namespaces" => options.allow_nested_namespaces = true,
                "--proxy-routed" => options.proxy_routed = true,
                "--" => {
                    options.command.extend(arguments);
                    break;
                }
                other => return Err(format!("unexpected argument: {other}")),
            }
        }
        if options.command.is_empty() {
            return Err("no command given".to_owned());
        }
        Ok(options)
    }

    fn apply_landlock(allow_write: &[PathBuf]) -> Result<(), String> {
        let abi = ABI::V1;
        let access = AccessFs::from_write(abi);
        let mut ruleset = Ruleset::default()
            .handle_access(access)
            .map_err(|error| error.to_string())?
            .create()
            .map_err(|error| error.to_string())?;
        for path in allow_write {
            let fd = PathFd::new(path).map_err(|error| format!("{}: {error}", path.display()))?;
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, access))
                .map_err(|error| error.to_string())?;
        }
        ruleset.restrict_self().map_err(|error| error.to_string())?;
        Ok(())
    }

    fn exec(command: &[String]) -> Result<(), String> {
        let Some((program, args)) = command.split_first() else {
            return Err("no command given".to_owned());
        };
        let error = std::process::Command::new(program).args(args).exec();
        Err(format!("could not exec {program}: {error}"))
    }
}

#[cfg(target_os = "linux")]
fn main() {
    if let Err(error) = linux::run() {
        eprintln!("mkbox-linux-apply: {error}");
        std::process::exit(126);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("mkbox-linux-apply is only available on Linux");
    std::process::exit(1);
}
