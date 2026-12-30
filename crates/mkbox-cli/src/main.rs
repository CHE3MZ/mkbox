//! The mkbox command line interface.

#![warn(missing_docs)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::error::ErrorKind;
use clap::{CommandFactory, Parser, ValueEnum};
use mkbox::{
    Availability, BackendSelection, Command, Config, DegradedReason, Platform, ViolationAction,
    WindowsTier, resolve,
};

mod help;
mod notice;
mod style;

use notice::Notice;

/// The config mkbox writes when asked to create a new one.
const DEFAULT_CONFIG: &str = r#"version: 1
backend: auto

filesystem:
  deny_read:
    - "~/.ssh"
    - "~/.aws"
    - "**/.env"
  allow_read: []
  allow_write:
    - "."
  deny_write:
    - ".git/hooks"
    - ".git/config"

network:
  allowed_domains: []
  denied_domains: []
  allow_local_binding: false
  allow_unix_sockets: []
"#;

fn main() -> ExitCode {
    apply_early_color();
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--landlock-apply")
    {
        return match run_landlock_apply(std::env::args().skip(2)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                Notice::Error.emit(&format!("landlock failed: {error}"));
                ExitCode::FAILURE
            }
        };
    }
    #[cfg(windows)]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--windows-command-runner")
    {
        return match run_windows_command_runner(std::env::args().skip(2)) {
            Ok(status) => exit_code(status.code()),
            Err(error) => {
                Notice::Error.emit(&format!("command runner failed: {error}"));
                ExitCode::FAILURE
            }
        };
    }
    #[cfg(windows)]
    if style::stdout_level() != style::Level::None || style::stderr_level() != style::Level::None {
        let _ = anstyle_query::windows::enable_ansi_colors();
    }
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                let cmd = Cli::command().color(clap_color());
                let _ = error.with_cmd(&cmd).print();
                return ExitCode::SUCCESS;
            }
            Notice::Error.emit(&clap_message(&error));
            return ExitCode::FAILURE;
        }
    };
    if let Some(mode) = cli.relay {
        return match run_relay(mode, cli.relay_unix, cli.relay_tcp) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                Notice::Error.emit(&format!("relay failed: {error}"));
                ExitCode::FAILURE
            }
        };
    }
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::Exit(status)) => exit_code(status.code()),
        Err(error) => {
            let notice = match &error {
                CliError::Usage(_) => Notice::Info,
                _ => Notice::Error,
            };
            notice.emit(&error.to_string());
            if !cli.json
                && let Some(hint) = error_hint(&error)
            {
                Notice::Info.emit(&format!("hint: {hint}"));
            }
            ExitCode::FAILURE
        }
    }
}

fn error_hint(error: &CliError) -> Option<&'static str> {
    match error {
        CliError::Incompatible(_) => Some("run mkbox --health to see what this host supports"),
        CliError::Config { .. } => Some(
            "check the config file for a typo or an unknown key, then run mkbox --init for an example",
        ),
        CliError::Read { .. } | CliError::Write { .. } => {
            Some("check that the path exists and this user can access it")
        }
        CliError::Timeout(_) => {
            Some("raise process.timeout_seconds in the config or pass a larger -t value")
        }
        CliError::Sandbox(mkbox::SandboxError::Spawn(_)) => {
            Some("check that the command and the selected backend are installed on this host")
        }
        CliError::Sandbox(mkbox::SandboxError::BackendUnavailable { .. }) => {
            Some("run mkbox --health to see what this host provides")
        }
        _ => None,
    }
}

fn clap_color() -> clap::ColorChoice {
    match style::color_choice() {
        style::ColorChoice::Auto => clap::ColorChoice::Auto,
        style::ColorChoice::Always => clap::ColorChoice::Always,
        style::ColorChoice::Never => clap::ColorChoice::Never,
    }
}

/// Apply `--color` before clap renders help or parse errors.
fn apply_early_color() {
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        let text = arg.to_string_lossy();
        if text == "--" {
            break;
        }
        let value = if let Some(value) = text.strip_prefix("--color=") {
            Some(value.to_owned())
        } else if text == "--color" {
            args.next().map(|next| next.to_string_lossy().into_owned())
        } else {
            None
        };
        if let Some(value) = value
            && let Ok(choice) = style::ColorChoice::from_str(&value, true)
        {
            style::set_color(choice);
        }
    }
}

/// Turn a clap parse error into a message without clap's own prefixes.
fn clap_message(error: &clap::Error) -> String {
    error
        .to_string()
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter(|line| !line.starts_with("For more information"))
        .map(|line| line.strip_prefix("error: ").unwrap_or(line))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(target_os = "linux")]
fn run_relay(
    mode: RelayModeArg,
    unix: Option<PathBuf>,
    tcp: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    use mkbox::relay::RelayMode;
    let tcp: std::net::SocketAddr = tcp.ok_or("missing --relay-tcp")?.parse()?;
    let unix = unix.ok_or("missing --relay-unix")?;
    let mode = match mode {
        RelayModeArg::UnixToTcp => RelayMode::UnixToTcp { unix, tcp },
        RelayModeArg::TcpToUnix => RelayMode::TcpToUnix { tcp, unix },
    };
    mkbox::relay::serve(&mode).map_err(Into::into)
}

#[cfg(not(target_os = "linux"))]
fn run_relay(
    _mode: RelayModeArg,
    _unix: Option<PathBuf>,
    _tcp: Option<String>,
) -> Result<(), String> {
    Err("the proxy relay is only available on Linux".to_owned())
}

#[cfg(target_os = "linux")]
fn run_landlock_apply(arguments: impl Iterator<Item = String>) -> Result<(), String> {
    use std::os::unix::process::CommandExt as _;

    let mut allow_write = Vec::new();
    let mut proxy_port = None;
    let mut allow_nested_namespaces = false;
    let mut arguments = arguments;
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--allow-write" => {
                let path = arguments
                    .next()
                    .ok_or_else(|| "--allow-write needs a path".to_owned())?;
                allow_write.push(PathBuf::from(path));
            }
            "--proxy-port" => {
                let port = arguments
                    .next()
                    .ok_or_else(|| "--proxy-port needs a port".to_owned())?;
                proxy_port = Some(port.parse().map_err(|_| "invalid proxy port".to_owned())?);
            }
            "--allow-nested-namespaces" => allow_nested_namespaces = true,
            "--" => break,
            other => return Err(format!("unexpected argument: {other}")),
        }
    }
    let command: Vec<String> = arguments.collect();
    let (program, args) = command
        .split_first()
        .ok_or_else(|| "no command given".to_owned())?;

    mkbox::landlock::apply(&allow_write, proxy_port, allow_nested_namespaces)?;
    let error = std::process::Command::new(program).args(args).exec();
    Err(format!("could not run {program}: {error}"))
}

#[cfg(not(target_os = "linux"))]
fn run_landlock_apply(_arguments: impl Iterator<Item = String>) -> Result<(), String> {
    Err("the landlock backend is only available on Linux".to_owned())
}

#[cfg(windows)]
fn run_windows_command_runner(
    arguments: impl Iterator<Item = String>,
) -> Result<std::process::ExitStatus, String> {
    let mut arguments = arguments;
    let capability_text = match arguments.next() {
        Some(arg) if arg == "--capability-sid" => arguments
            .next()
            .ok_or_else(|| "--capability-sid needs a SID".to_owned())?,
        other => {
            return Err(format!(
                "unexpected argument: {}",
                other.unwrap_or_default()
            ));
        }
    };
    let capability =
        mkbox::Sid::from_string(&capability_text).map_err(|error| error.to_string())?;
    let mut chunked_env = false;
    loop {
        match arguments.next().as_deref() {
            Some("--chunked-env") => chunked_env = true,
            Some("--") => break,
            other => {
                return Err(format!(
                    "unexpected argument: {}",
                    other.unwrap_or_default()
                ));
            }
        }
    }
    let command: Vec<String> = arguments.collect();
    let (program, args) = command
        .split_first()
        .ok_or_else(|| "no command given".to_owned())?;
    let cwd = std::env::current_dir().map_err(|error| error.to_string())?;
    mkbox::runner::run(&capability, program, args, &cwd, chunked_env)
        .map_err(|error| error.to_string())
}

fn exit_code(code: Option<i32>) -> ExitCode {
    code.and_then(|value| u8::try_from(value).ok())
        .map_or(ExitCode::FAILURE, ExitCode::from)
}

/// The config file name `--init` writes and the first one mkbox looks for.
const DEFAULT_CONFIG_NAME: &str = "mkbox.yml";
/// The config file names mkbox looks for, in priority order.
const CONFIG_CANDIDATES: [&str; 4] = ["mkbox.yml", "mkbox.yaml", ".mkbox.yml", ".mkbox.yaml"];
/// The file names mkbox looks for in the per-user config directory, in
/// priority order.
const USER_CONFIG_CANDIDATES: [&str; 2] = ["config.yml", "config.yaml"];

/// Run commands in a sandbox.
#[derive(Debug, Parser)]
#[command(name = "mkbox", version, about = help::ABOUT, styles = help::styles())]
#[expect(clippy::struct_excessive_bools)]
struct Cli {
    /// Produce color output.
    #[arg(
        long,
        global = true,
        value_enum,
        default_value = "auto",
        value_name = "WHEN"
    )]
    color: style::ColorChoice,

    /// Show verbose logging text.
    #[arg(short = 'v', long)]
    verbose: bool,

    /// Backend for the sandbox. Defaults to auto.
    #[arg(short = 'b', long, value_enum)]
    backend: Option<BackendArg>,

    /// Path to the config file.
    #[arg(short = 'c', long)]
    config: Option<PathBuf>,

    /// The working directory for the sandbox.
    #[arg(short = 'd', long)]
    dir: Option<PathBuf>,

    /// An identifier for this command, used to attribute violations.
    #[arg(short = 'i', long)]
    id: Option<String>,

    /// Run the command under a pseudo-terminal.
    #[arg(short = 'P', long)]
    pty: bool,

    /// Use a JSON output format.
    #[arg(short = 'j', long)]
    json: bool,

    /// Profile for the sandbox.
    #[arg(short = 'p', long)]
    profile: Option<String>,

    /// Timeout duration in seconds.
    #[arg(short = 't', long)]
    timeout: Option<u64>,

    /// Show the OS elevation status and health.
    #[arg(short = 'H', long, help_heading = "Actions")]
    health: bool,

    /// Install or remove the OS setup. Defaults to install.
    #[arg(
        short = 'S',
        long,
        value_enum,
        num_args = 0..=1,
        default_missing_value = "install",
        help_heading = "Actions"
    )]
    setup: Option<SetupAction>,

    /// Create a new mkbox config file.
    #[arg(short = 'I', long, help_heading = "Actions")]
    init: bool,

    /// Internal: install or remove the Windows egress fence.
    #[arg(long, value_enum, hide = true)]
    fence: Option<SetupAction>,

    /// Internal: relay proxy traffic between a Unix socket and TCP.
    #[arg(long, value_enum, hide = true)]
    relay: Option<RelayModeArg>,

    /// Internal: Unix socket path for the proxy relay.
    #[arg(long, hide = true)]
    relay_unix: Option<PathBuf>,

    /// Internal: TCP address for the proxy relay.
    #[arg(long, hide = true)]
    relay_tcp: Option<String>,

    /// The command to run.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

/// The direction of the internal proxy relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum RelayModeArg {
    /// Accept Unix connections and forward them to TCP.
    UnixToTcp,
    /// Accept TCP connections and forward them to Unix.
    TcpToUnix,
}

/// The backend as written on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum BackendArg {
    /// Pick the strongest backend the host supports.
    Auto,
    /// The Linux bubblewrap backend.
    Bwrap,
    /// The Linux Landlock backend.
    Landlock,
    /// The macOS seatbelt backend.
    Seatbelt,
    /// The Windows PSEC backend.
    Psec,
    /// The provisioned Windows account.
    Elevated,
    /// The account-free Windows backend.
    Restricted,
}

impl From<BackendArg> for BackendSelection {
    fn from(value: BackendArg) -> Self {
        match value {
            BackendArg::Auto => Self::Auto,
            BackendArg::Bwrap => Self::Bwrap,
            BackendArg::Landlock => Self::Landlock,
            BackendArg::Seatbelt => Self::Seatbelt,
            BackendArg::Psec => Self::Psec,
            BackendArg::Elevated => Self::Elevated,
            BackendArg::Restricted => Self::Restricted,
        }
    }
}

/// What the setup action should do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum SetupAction {
    /// Install the system changes the sandbox needs.
    Install,
    /// Remove the system changes.
    Uninstall,
}

/// The action the caller asked for, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Health,
    Setup(SetupAction),
    Fence(SetupAction),
    Init,
}

#[derive(Debug, thiserror::Error)]
enum CliError {
    #[error("{0}")]
    Usage(String),
    #[error("{0}")]
    Incompatible(String),
    #[error("could not parse {path}: {reason}")]
    Config { path: String, reason: String },
    #[error("could not read {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("could not write {path}: {source}")]
    Write {
        path: String,
        source: std::io::Error,
    },
    #[error(transparent)]
    Sandbox(#[from] mkbox::SandboxError),
    #[error("setup failed: {0}")]
    Setup(String),
    #[error("could not wait for the sandboxed process: {source}")]
    Wait { source: std::io::Error },
    #[error("the command timed out after {0} seconds")]
    Timeout(u64),
    #[error("the command exited with {0}")]
    Exit(std::process::ExitStatus),
}

fn validate_settings(cli: &Cli) -> Result<(), CliError> {
    if cfg!(windows) && cli.pty {
        return Err(CliError::Incompatible(
            "a pseudo-terminal is not available on Windows".to_owned(),
        ));
    }
    if let Some(dir) = &cli.dir
        && !dir.is_dir()
    {
        return Err(CliError::Incompatible(format!(
            "the working directory {} does not exist",
            dir.display()
        )));
    }
    let config = load_config(cli)?;
    let policy = config.policy(cli.profile.as_deref())?;
    let selection = selection(cli, &config);
    let platform = Platform::current();
    let available = availability(&config);
    let resolution = resolve(selection, platform, available, &policy)?;
    mkbox::check_prerequisite(resolution.tier, available, &config.backend_options())?;
    Ok(())
}

fn run(cli: &Cli) -> Result<(), CliError> {
    if !cli.init {
        validate_settings(cli)?;
    }
    match selected_action(cli)? {
        Some(Action::Health) => health(cli),
        Some(Action::Setup(action)) => setup(cli, action),
        Some(Action::Fence(action)) => fence(action),
        Some(Action::Init) => init(cli),
        None => run_command(cli),
    }
}

fn selected_action(cli: &Cli) -> Result<Option<Action>, CliError> {
    let setup = cli.setup.map(Action::Setup);
    let mut chosen = None;
    for (enabled, action) in [
        (cli.health, Some(Action::Health)),
        (setup.is_some(), setup),
        (cli.fence.is_some(), cli.fence.map(Action::Fence)),
        (cli.init, Some(Action::Init)),
    ] {
        if enabled {
            if chosen.is_some() {
                return Err(CliError::Usage("run only one action at a time".to_owned()));
            }
            chosen = action;
        }
    }

    if chosen.is_some() && !cli.command.is_empty() {
        return Err(CliError::Usage(
            "an action cannot be combined with a command".to_owned(),
        ));
    }
    if chosen.is_none() && cli.command.is_empty() {
        return Err(CliError::Usage(
            "no command given and no action selected".to_owned(),
        ));
    }
    Ok(chosen)
}

struct HealthCheck {
    name: &'static str,
    status: &'static str,
    detail: String,
    remedy: Option<String>,
}

fn health_checks(
    platform: Platform,
    availability: mkbox::Availability,
    resolution: &mkbox::Resolution,
    options: &mkbox::BackendOptions,
) -> Vec<HealthCheck> {
    let mut checks = Vec::new();
    match platform {
        Platform::Linux => {
            checks.push(HealthCheck {
                name: "bubblewrap",
                status: if availability.bwrap { "ok" } else { "missing" },
                detail: if availability.bwrap {
                    "found on PATH".to_owned()
                } else {
                    "bubblewrap is not installed".to_owned()
                },
                remedy: (!availability.bwrap).then(|| {
                    "install bubblewrap with your package manager to use the primary Linux backend"
                        .to_owned()
                }),
            });
            checks.push(HealthCheck {
                name: "landlock",
                status: if availability.landlock {
                    "ok"
                } else {
                    "missing"
                },
                detail: if availability.landlock {
                    "the kernel supports Landlock".to_owned()
                } else {
                    "this kernel does not support Landlock".to_owned()
                },
                remedy: (!availability.landlock)
                    .then(|| "use a Linux 5.13 or newer kernel with Landlock enabled".to_owned()),
            });
        }
        Platform::Macos => {
            let present = std::path::Path::new("/usr/bin/sandbox-exec").is_file();
            checks.push(HealthCheck {
                name: "sandbox-exec",
                status: if present { "ok" } else { "missing" },
                detail: "/usr/bin/sandbox-exec".to_owned(),
                remedy: (!present).then(|| "reinstall macOS seatbelt support".to_owned()),
            });
        }
        Platform::Windows => {
            checks.push(HealthCheck {
                name: "elevated account",
                status: if availability.elevated_provisioned {
                    "ok"
                } else {
                    "missing"
                },
                detail: "the provisioned sandbox account and WFP fence".to_owned(),
                remedy: (!availability.elevated_provisioned)
                    .then(|| "run mkbox --setup install from an administrator shell".to_owned()),
            });
            checks.push(HealthCheck {
                name: "psec",
                status: if availability.psec { "ok" } else { "missing" },
                detail: "Process Security Environment APIs".to_owned(),
                remedy: None,
            });
        }
    }
    match mkbox::check_prerequisite(resolution.tier, availability, options) {
        Ok(()) => checks.push(HealthCheck {
            name: "selected backend",
            status: "ok",
            detail: format!("{:?} is ready", resolution.tier),
            remedy: None,
        }),
        Err(error) => checks.push(HealthCheck {
            name: "selected backend",
            status: "fail",
            detail: error.to_string(),
            remedy: error_hint(&CliError::Sandbox(error)).map(str::to_owned),
        }),
    }
    checks
}

fn health(cli: &Cli) -> Result<(), CliError> {
    let config = load_config(cli)?;
    let policy = config.policy(cli.profile.as_deref())?;
    let selection = selection(cli, &config);
    let platform = Platform::current();
    let availability = availability(&config);
    let resolution = resolve(selection, platform, availability, &policy)?;
    let checks = health_checks(
        platform,
        availability,
        &resolution,
        &config.backend_options(),
    );

    if cli.json {
        let payload = serde_json::json!({
            "platform": format!("{platform:?}"),
            "selection": format!("{selection:?}"),
            "tier": format!("{:?}", resolution.tier),
            "prerequisite": format!("{:?}", resolution.tier.prerequisite()),
            "degraded": resolution
                .degraded
                .iter()
                .map(|reason| format!("{reason:?}"))
                .collect::<Vec<_>>(),
            "capabilities": {
                "read_deny": resolution.capabilities.fs_read_deny,
                "write_deny": resolution.capabilities.fs_write_deny,
                "network": format!("{:?}", resolution.capabilities.network),
                "needs_provisioning": resolution.capabilities.needs_provisioning,
            },
            "checks": checks
                .iter()
                .map(|check| serde_json::json!({
                    "name": check.name,
                    "status": check.status,
                    "detail": check.detail,
                    "remedy": check.remedy,
                }))
                .collect::<Vec<_>>(),
        });
        println!("{payload}");
    } else {
        let theme = style::Theme::new(style::stdout_level());
        println!("{}", theme.field("platform", &format!("{platform:?}")));
        println!("{}", theme.field("selection", &format!("{selection:?}")));
        println!("{}", theme.field("tier", &format!("{:?}", resolution.tier)));
        println!(
            "{}",
            theme.field(
                "prerequisite",
                &format!("{:?}", resolution.tier.prerequisite())
            )
        );
        println!(
            "{}",
            theme.field("network", &format!("{:?}", resolution.capabilities.network))
        );
        println!(
            "{}",
            theme.field(
                "needs provisioning",
                &resolution.capabilities.needs_provisioning.to_string()
            )
        );
        for reason in &resolution.degraded {
            println!("{}", theme.field("degraded", &format!("{reason:?}")));
        }
        for check in &checks {
            println!(
                "{}",
                theme.field(
                    &format!("check {}: {}", check.name, check.status),
                    &check.detail
                )
            );
            if let Some(remedy) = &check.remedy {
                println!("{}", theme.field("remedy", remedy));
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn setup(cli: &Cli, action: SetupAction) -> Result<(), CliError> {
    let account = load_config(cli)?.windows.account;
    let message = match action {
        SetupAction::Install => format!("sandbox account '{account}' is ready"),
        SetupAction::Uninstall => format!("sandbox account '{account}' removed"),
    };
    let os_action = match action {
        SetupAction::Install => mkbox::SetupAction::Install,
        SetupAction::Uninstall => mkbox::SetupAction::Uninstall,
    };
    mkbox::setup(os_action, &account)
        .map_err(|error| CliError::Setup(format!("setup failed: {error}")))?;
    Notice::Success.emit(&message);
    Ok(())
}

#[cfg(not(windows))]
#[expect(clippy::unnecessary_wraps)]
fn setup(_cli: &Cli, _action: SetupAction) -> Result<(), CliError> {
    let theme = style::Theme::new(style::stdout_level());
    println!(
        "{}",
        style::paint(theme.muted, "nothing to set up on this platform")
    );
    Ok(())
}

#[cfg(windows)]
fn fence(action: SetupAction) -> Result<(), CliError> {
    let result = match action {
        SetupAction::Install => mkbox::install_fence(false),
        SetupAction::Uninstall => mkbox::uninstall_fence().map(|_| ()),
    };
    result.map_err(|error| CliError::Setup(format!("could not update the egress fence: {error}")))
}

#[cfg(not(windows))]
#[expect(clippy::unnecessary_wraps)]
fn fence(_action: SetupAction) -> Result<(), CliError> {
    let theme = style::Theme::new(style::stdout_level());
    println!(
        "{}",
        style::paint(theme.muted, "nothing to set up on this platform")
    );
    Ok(())
}

fn init(cli: &Cli) -> Result<(), CliError> {
    let path = config_path(cli);
    if path.exists() {
        return Err(CliError::Usage(format!(
            "{} already exists",
            path.display()
        )));
    }
    std::fs::write(&path, DEFAULT_CONFIG).map_err(|source| CliError::Write {
        path: path.display().to_string(),
        source,
    })?;
    let theme = style::Theme::new(style::stdout_level());
    println!(
        "{} {}",
        style::paint(theme.success, "wrote"),
        style::paint(theme.accent, &path.display().to_string())
    );
    Ok(())
}

fn run_command(cli: &Cli) -> Result<(), CliError> {
    let config = load_config(cli)?;
    let policy = config.policy(cli.profile.as_deref())?;
    let selection = selection(cli, &config);
    let platform = Platform::current();
    let availability = availability(&config);

    let resolution = resolve(selection, platform, availability, &policy)?;
    if !cli.json {
        for reason in &resolution.degraded {
            Notice::Warning.emit(degraded_note(*reason));
        }
    }

    let (program, args) = cli
        .command
        .split_first()
        .ok_or_else(|| CliError::Usage("no command given".to_owned()))?;
    let directory = cli
        .dir
        .clone()
        .unwrap_or_else(|| config.process.workdir.clone());
    let command = Command {
        program: program.clone(),
        args: args.to_vec(),
        cwd: absolute_dir(Some(&directory)),
        id: cli.id.clone(),
        env: config
            .environment
            .set
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
        env_remove: config.environment.unset.clone(),
        clear_env: !config.environment.inherit,
    };

    let timeout = cli.timeout.unwrap_or(config.process.timeout_seconds);

    if cli.verbose {
        Notice::Info.emit(&format!(
            "platform={platform:?} selection={selection:?} program={program} timeout={timeout}"
        ));
    }

    let mut options = config.backend_options();
    options.pty = cli.pty;
    let mut process = mkbox::spawn(
        &policy,
        &command,
        selection,
        platform,
        availability,
        &options,
    )?;
    let readers = forward_streams(&mut process);
    let status = wait_with_timeout(&mut process, timeout)?;
    let violations = process.violations();
    drop(process);
    for reader in readers {
        let _ = reader.join();
    }
    if cli.json {
        println!(
            "{}",
            run_json(platform, selection, &resolution, status, &violations)
        );
        if config.violations.on == ViolationAction::Error && !violations.is_empty() {
            return Err(CliError::Setup(
                "the sandbox refused a connection".to_owned(),
            ));
        }
    } else {
        report_violations(&violations, config.violations.on)?;
    }
    if status.success() {
        Ok(())
    } else {
        Err(CliError::Exit(status))
    }
}

fn run_json(
    platform: Platform,
    selection: BackendSelection,
    resolution: &mkbox::Resolution,
    status: std::process::ExitStatus,
    violations: &[mkbox::Violation],
) -> serde_json::Value {
    serde_json::json!({
        "platform": format!("{platform:?}"),
        "selection": format!("{selection:?}"),
        "tier": format!("{:?}", resolution.tier),
        "prerequisite": format!("{:?}", resolution.tier.prerequisite()),
        "degraded": resolution
            .degraded
            .iter()
            .map(|reason| format!("{reason:?}"))
            .collect::<Vec<_>>(),
        "exit_code": status.code(),
        "success": status.success(),
        "violations": violations
            .iter()
            .map(|violation| serde_json::json!({
                "id": violation.id,
                "host": violation.host,
                "port": violation.port,
                "reason": violation.reason,
            }))
            .collect::<Vec<_>>(),
    })
}

/// Copy the sandboxed process's output to this process's own streams.
///
/// Backends that hand back piped output get a reader thread each; the Windows
/// account path has no pipes, so this returns nothing there.
fn forward_streams(process: &mut mkbox::SandboxedProcess) -> Vec<std::thread::JoinHandle<()>> {
    let mut readers = Vec::new();
    if let Some(child) = process.child() {
        if let Some(mut stdout) = child.stdout.take() {
            readers.push(std::thread::spawn(move || {
                let _ = std::io::copy(&mut stdout, &mut std::io::stdout());
            }));
        }
        if let Some(mut stderr) = child.stderr.take() {
            readers.push(std::thread::spawn(move || {
                let _ = std::io::copy(&mut stderr, &mut std::io::stderr());
            }));
        }
    }
    if let Some(mut output) = process.take_output() {
        readers.push(std::thread::spawn(move || {
            let _ = std::io::copy(&mut output, &mut std::io::stdout());
        }));
    }
    #[cfg(unix)]
    {
        if let Some(mut reader) = process.take_reader() {
            readers.push(std::thread::spawn(move || {
                let _ = std::io::copy(&mut reader, &mut std::io::stdout());
            }));
        }
        if let Some(mut writer) = process.take_writer() {
            std::thread::spawn(move || {
                let mut stdin = std::io::stdin();
                let _ = std::io::copy(&mut stdin, &mut writer);
            });
        }
    }
    readers
}

fn report_violations(violations: &[mkbox::Violation], on: ViolationAction) -> Result<(), CliError> {
    for violation in violations {
        let tag = violation
            .id
            .as_deref()
            .map_or_else(String::new, |id| format!("[{id}] "));
        Notice::Warning.emit(&format!(
            "{tag}refused {}:{} ({})",
            violation.host, violation.port, violation.reason
        ));
    }
    if on == ViolationAction::Error && !violations.is_empty() {
        return Err(CliError::Setup(
            "the sandbox refused a connection".to_owned(),
        ));
    }
    Ok(())
}

fn degraded_note(reason: DegradedReason) -> &'static str {
    match reason {
        DegradedReason::NetworkProxyOnly => {
            "network egress is enforced only through the proxy; the OS fence is not active"
        }
        DegradedReason::ReadDenyUnsupported => {
            "denied read paths stay readable; this backend cannot deny reads"
        }
        DegradedReason::BwrapFallback => {
            "bubblewrap was not found; falling back to landlock, which offers weaker isolation"
        }
    }
}

fn availability(config: &Config) -> Availability {
    let base = mkbox::availability();
    match config.windows.tier {
        WindowsTier::Auto => base,
        WindowsTier::Elevated => Availability {
            psec: false,
            elevated_provisioned: true,
            ..base
        },
        WindowsTier::Restricted => Availability {
            psec: false,
            elevated_provisioned: false,
            ..base
        },
    }
}

fn wait_with_timeout(
    process: &mut mkbox::SandboxedProcess,
    seconds: u64,
) -> Result<std::process::ExitStatus, CliError> {
    if seconds == 0 {
        return process.wait().map_err(|source| CliError::Wait { source });
    }
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        if let Some(status) = process
            .try_wait()
            .map_err(|source| CliError::Wait { source })?
        {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            let _ = process.kill();
            let _ = process.wait();
            return Err(CliError::Timeout(seconds));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn absolute_dir(dir: Option<&std::path::Path>) -> PathBuf {
    match dir {
        Some(path) if path.is_absolute() => path.to_path_buf(),
        Some(path) => {
            std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
        }
        None => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    }
}

fn selection(cli: &Cli, config: &Config) -> BackendSelection {
    cli.backend
        .map_or_else(|| config.selection(), BackendSelection::from)
}

fn config_path(cli: &Cli) -> PathBuf {
    cli.config
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_NAME))
}

fn discover_in(dir: &std::path::Path, candidates: &[&str]) -> Option<PathBuf> {
    candidates
        .iter()
        .map(|name| dir.join(name))
        .find(|path| path.exists())
}

/// The per-user config directory: `$XDG_CONFIG_HOME/mkbox`, or
/// `~/.config/mkbox` when `XDG_CONFIG_HOME` is not set.
fn user_config_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|value| !value.is_empty()) {
        return Some(PathBuf::from(xdg).join("mkbox"));
    }
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    Some(PathBuf::from(home).join(".config").join("mkbox"))
}

fn discover_config(cli: &Cli) -> Option<PathBuf> {
    cli.config
        .clone()
        .or_else(|| discover_in(std::path::Path::new("."), &CONFIG_CANDIDATES))
        .or_else(|| user_config_dir().and_then(|dir| discover_in(&dir, &USER_CONFIG_CANDIDATES)))
}

fn load_config(cli: &Cli) -> Result<Config, CliError> {
    let Some(path) = discover_config(cli) else {
        return Ok(Config::default());
    };
    match std::fs::read_to_string(&path) {
        Ok(text) => serde_saphyr::from_str(&text).map_err(|error| CliError::Config {
            path: path.display().to_string(),
            reason: error.to_string(),
        }),
        Err(source) => Err(CliError::Read {
            path: path.display().to_string(),
            source,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BackendArg, CONFIG_CANDIDATES, Cli, CliError, DEFAULT_CONFIG, SetupAction,
        USER_CONFIG_CANDIDATES, absolute_dir, config_path, degraded_note, discover_in, error_hint,
        health_checks, report_violations, run, run_json, selection, style, validate_settings,
    };
    use clap::Parser;
    use mkbox::{BackendSelection, Config, DegradedReason, Platform, Violation, ViolationAction};
    use std::path::{Path, PathBuf};

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).expect("args should parse")
    }

    #[test]
    fn parses_every_option() {
        let cli = parse(&[
            "mkbox", "-v", "-b", "bwrap", "-c", "x.yml", "-d", "/tmp", "-p", "p1", "-t", "5", "-j",
            "--id", "tool", "--pty", "echo", "hi",
        ]);
        assert!(cli.verbose);
        assert_eq!(cli.backend, Some(BackendArg::Bwrap));
        assert_eq!(cli.config, Some(PathBuf::from("x.yml")));
        assert_eq!(cli.dir, Some(PathBuf::from("/tmp")));
        assert_eq!(cli.profile.as_deref(), Some("p1"));
        assert_eq!(cli.timeout, Some(5));
        assert!(cli.json);
        assert_eq!(cli.id.as_deref(), Some("tool"));
        assert!(cli.pty);
    }

    #[test]
    fn the_backend_flag_beats_the_config() {
        let cli = parse(&["mkbox", "-b", "psec", "echo"]);
        assert_eq!(selection(&cli, &Config::default()), BackendSelection::Psec);
        let cli = parse(&["mkbox", "echo"]);
        assert_eq!(selection(&cli, &Config::default()), BackendSelection::Auto);
    }

    #[test]
    fn the_degraded_note_names_the_proxy() {
        assert!(degraded_note(DegradedReason::NetworkProxyOnly).contains("proxy"));
    }

    #[test]
    fn the_fallback_note_names_both_backends() {
        let note = degraded_note(DegradedReason::BwrapFallback);
        assert!(note.contains("bubblewrap"), "{note}");
        assert!(note.contains("landlock"), "{note}");
    }

    #[test]
    fn violations_warn_or_fail() {
        let violation = Violation {
            host: "h".to_owned(),
            port: 80,
            reason: "denied".to_owned(),
            id: Some("tool".to_owned()),
        };
        assert!(report_violations(std::slice::from_ref(&violation), ViolationAction::Warn).is_ok());
        assert!(
            report_violations(std::slice::from_ref(&violation), ViolationAction::Error).is_err()
        );
        assert!(report_violations(&[], ViolationAction::Error).is_ok());
    }

    #[test]
    fn absolute_dir_keeps_and_resolves_paths() {
        let absolute = std::env::temp_dir();
        assert_eq!(absolute_dir(Some(&absolute)), absolute);
        assert!(absolute_dir(Some(Path::new("sub"))).is_absolute());
    }

    #[test]
    fn config_path_uses_the_flag_or_the_default() {
        let cli = parse(&["mkbox", "-c", "custom.yml", "echo"]);
        assert_eq!(config_path(&cli), PathBuf::from("custom.yml"));
        assert_eq!(
            config_path(&parse(&["mkbox", "echo"])),
            PathBuf::from("mkbox.yml")
        );
    }

    #[test]
    fn json_run_includes_status_and_violations() {
        let resolution = mkbox::resolve(
            BackendSelection::Auto,
            Platform::current(),
            mkbox::availability(),
            &mkbox::SandboxPolicy::default(),
        )
        .expect("resolve");
        let mut command = std::process::Command::new(if cfg!(windows) { "cmd" } else { "true" });
        if cfg!(windows) {
            command.args(["/C", "exit 0"]);
        }
        let status = command.status().expect("status");
        let violations = vec![Violation {
            id: Some("tool".to_owned()),
            host: "blocked.example".to_owned(),
            port: 443,
            reason: "not-allowed".to_owned(),
        }];
        let payload = run_json(
            Platform::current(),
            BackendSelection::Auto,
            &resolution,
            status,
            &violations,
        );
        assert_eq!(payload["success"], true);
        assert_eq!(payload["exit_code"], 0);
        assert_eq!(payload["tier"], format!("{:?}", resolution.tier));
        assert_eq!(payload["violations"][0]["host"], "blocked.example");
        assert_eq!(payload["violations"][0]["reason"], "not-allowed");
    }

    #[test]
    fn health_prints_text_without_json() {
        assert!(run(&parse(&["mkbox", "--health"])).is_ok());
    }

    #[test]
    fn incompatible_backend_is_rejected_without_a_command() {
        let wrong = if cfg!(windows) { "landlock" } else { "psec" };
        let cli = parse(&["mkbox", "--backend", wrong]);
        let error = validate_settings(&cli).expect_err("the backend is on the wrong platform");
        assert!(
            matches!(
                error,
                CliError::Sandbox(mkbox::SandboxError::BackendRejected { .. })
            ),
            "{error:?}"
        );
    }

    #[test]
    fn health_checks_report_the_selected_backend() {
        let availability = mkbox::availability();
        let resolution = mkbox::resolve(
            BackendSelection::Auto,
            Platform::current(),
            availability,
            &mkbox::SandboxPolicy::default(),
        )
        .expect("resolve");
        let checks = health_checks(
            Platform::current(),
            availability,
            &resolution,
            &mkbox::BackendOptions::default(),
        );
        assert!(checks.iter().any(|check| check.name == "selected backend"));
    }

    #[test]
    fn common_errors_carry_a_hint() {
        let config = CliError::Config {
            path: "mkbox.yml".to_owned(),
            reason: "unknown field".to_owned(),
        };
        assert!(error_hint(&config).expect("hint").contains("config"));
        assert!(
            error_hint(&CliError::Timeout(5))
                .expect("hint")
                .contains("-t")
        );
        assert_eq!(error_hint(&CliError::Usage("no command".to_owned())), None);
    }

    #[test]
    fn parses_the_color_choice() {
        assert_eq!(
            parse(&["mkbox", "--color", "always", "echo"]).color,
            style::ColorChoice::Always
        );
        assert_eq!(
            parse(&["mkbox", "--color=never", "echo"]).color,
            style::ColorChoice::Never
        );
    }

    #[test]
    fn parses_a_command() {
        let cli = parse(&["mkbox", "echo", "hi"]);
        assert_eq!(cli.command.join(" "), "echo hi");
    }

    #[test]
    fn parses_an_action() {
        let cli = parse(&["mkbox", "--health"]);
        assert!(cli.health);
        assert_eq!(cli.command, Vec::<String>::new());
    }

    #[test]
    fn rejects_two_actions() {
        let cli = parse(&["mkbox", "--health", "--setup"]);
        assert!(matches!(run(&cli), Err(CliError::Usage(_))));
    }

    #[test]
    fn rejects_an_action_with_a_command() {
        let cli = parse(&["mkbox", "--health", "echo"]);
        assert!(matches!(run(&cli), Err(CliError::Usage(_))));
    }

    #[test]
    fn rejects_no_command_and_no_action() {
        let cli = parse(&["mkbox"]);
        assert!(matches!(run(&cli), Err(CliError::Usage(_))));
    }

    #[test]
    fn health_succeeds() {
        let cli = parse(&["mkbox", "--health", "--json"]);
        assert!(run(&cli).is_ok());
    }

    #[test]
    fn init_writes_a_parseable_config() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(".mkbox.yml");
        let path_arg = path.to_str().expect("utf-8 path").to_owned();
        let cli = parse(&["mkbox", "--init", "--config", &path_arg]);
        run(&cli).expect("init should succeed");

        let text = std::fs::read_to_string(&path).expect("config written");
        assert_eq!(text, DEFAULT_CONFIG);
        let _config: mkbox::Config = serde_saphyr::from_str(&text).expect("config parses");
    }

    #[test]
    fn init_refuses_to_overwrite() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(".mkbox.yml");
        let path_arg = path.to_str().expect("utf-8 path").to_owned();
        let cli = parse(&["mkbox", "--init", "--config", &path_arg]);
        run(&cli).expect("first init should succeed");
        assert!(matches!(run(&cli), Err(CliError::Usage(_))));
    }

    #[test]
    fn a_bad_config_is_reported() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(".mkbox.yml");
        std::fs::write(&path, "version: 1\nbogus: true\n").expect("write config");
        let path_arg = path.to_str().expect("utf-8 path").to_owned();
        let cli = parse(&["mkbox", "--health", "--config", &path_arg]);
        assert!(matches!(run(&cli), Err(CliError::Config { .. })));
    }

    #[test]
    fn a_missing_explicit_config_is_reported() {
        let cli = parse(&["mkbox", "--health", "--config", "does-not-exist.yml"]);
        assert!(matches!(run(&cli), Err(CliError::Read { .. })));
    }

    #[test]
    fn a_command_with_psec_is_rejected_before_spawning() {
        let cli = parse(&["mkbox", "-v", "--backend", "psec", "echo", "hi"]);
        assert!(matches!(run(&cli), Err(CliError::Sandbox(_))));
    }

    #[test]
    #[cfg(not(windows))]
    fn setup_does_nothing_off_windows() {
        assert!(run(&parse(&["mkbox", "--setup"])).is_ok());
        assert!(run(&parse(&["mkbox", "--setup", "uninstall"])).is_ok());
    }

    #[test]
    fn psec_without_support_is_rejected() {
        let cli = parse(&["mkbox", "--health", "--backend", "psec"]);
        assert!(matches!(run(&cli), Err(CliError::Sandbox(_))));
    }

    #[test]
    fn config_search_prefers_mkbox_yml() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(dir.path().join(".mkbox.yml"), "version: 1\n").expect("write");
        std::fs::write(dir.path().join("mkbox.yaml"), "version: 1\n").expect("write");
        assert_eq!(
            discover_in(dir.path(), &CONFIG_CANDIDATES),
            Some(dir.path().join("mkbox.yaml"))
        );
        std::fs::write(dir.path().join("mkbox.yml"), "version: 1\n").expect("write");
        assert_eq!(
            discover_in(dir.path(), &CONFIG_CANDIDATES),
            Some(dir.path().join("mkbox.yml"))
        );
    }

    #[test]
    fn user_config_prefers_yml_over_yaml() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(dir.path().join("config.yaml"), "version: 1\n").expect("write");
        assert_eq!(
            discover_in(dir.path(), &USER_CONFIG_CANDIDATES),
            Some(dir.path().join("config.yaml"))
        );
        std::fs::write(dir.path().join("config.yml"), "version: 1\n").expect("write");
        assert_eq!(
            discover_in(dir.path(), &USER_CONFIG_CANDIDATES),
            Some(dir.path().join("config.yml"))
        );
    }

    #[test]
    fn setup_defaults_to_install_and_accepts_uninstall() {
        assert_eq!(
            parse(&["mkbox", "--setup"]).setup,
            Some(SetupAction::Install)
        );
        assert_eq!(
            parse(&["mkbox", "--setup", "uninstall"]).setup,
            Some(SetupAction::Uninstall)
        );
    }
}
