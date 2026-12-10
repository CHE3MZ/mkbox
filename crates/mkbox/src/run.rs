//! Spawning a sandboxed process.

use std::io;
use std::process::{Child, ExitStatus};
use std::sync::{Arc, Mutex};

use mkbox_core::{
    Availability, BackendOptions, BackendSelection, Command, NetworkPolicy, Platform, Resolution,
    Result, SandboxError, SandboxPolicy, Tier, Violation, resolve,
};

/// A spawned sandboxed process.
#[derive(Debug)]
pub struct SandboxedProcess {
    resolution: Resolution,
    inner: Inner,
    violations: Arc<Mutex<Vec<Violation>>>,
    #[cfg(target_os = "linux")]
    bridge: Option<NetworkBridge>,
}

/// The running process, in whatever form the backend produced.
#[derive(Debug)]
enum Inner {
    /// A child from the standard library.
    #[cfg_attr(windows, allow(dead_code))]
    Child(Child),
    /// A process running as the provisioned Windows account.
    #[cfg(windows)]
    Windows(mkbox_windows::SandboxProcess),
}

impl SandboxedProcess {
    /// The backend and guarantees chosen for this process.
    #[must_use]
    pub fn resolution(&self) -> &Resolution {
        &self.resolution
    }

    /// The backend that was chosen.
    #[must_use]
    pub fn tier(&self) -> Tier {
        self.resolution.tier
    }

    /// The network destinations this sandbox refused.
    #[must_use]
    pub fn violations(&self) -> Vec<Violation> {
        self.violations
            .lock()
            .map(|list| list.clone())
            .unwrap_or_default()
    }

    /// The process id.
    #[must_use]
    pub fn id(&self) -> u32 {
        match &self.inner {
            Inner::Child(child) => child.id(),
            #[cfg(windows)]
            Inner::Windows(process) => process.id(),
        }
    }

    /// The standard-library child, when the backend produced one.
    ///
    /// The Windows account path owns its process directly, so this is `None`
    /// there.
    pub fn child(&mut self) -> Option<&mut Child> {
        match &mut self.inner {
            Inner::Child(child) => Some(child),
            #[cfg(windows)]
            Inner::Windows(_) => None,
        }
    }

    /// Check whether the process has exited, without blocking.
    ///
    /// # Errors
    ///
    /// Returns the IO error from checking.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match &mut self.inner {
            Inner::Child(child) => child.try_wait(),
            #[cfg(windows)]
            Inner::Windows(process) => process.try_wait(),
        }
    }

    /// Take the reader for the process's combined output, on backends that
    /// capture it into one stream.
    pub fn take_output(&mut self) -> Option<std::fs::File> {
        match &mut self.inner {
            Inner::Child(_) => None,
            #[cfg(windows)]
            Inner::Windows(process) => process.take_output(),
        }
    }

    /// Wait for the process to exit.
    ///
    /// # Errors
    ///
    /// Returns the IO error from waiting.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        match &mut self.inner {
            Inner::Child(child) => child.wait(),
            #[cfg(windows)]
            Inner::Windows(process) => process.wait(),
        }
    }

    /// Kill the process.
    ///
    /// # Errors
    ///
    /// Returns the IO error from killing.
    pub fn kill(&mut self) -> io::Result<()> {
        match &mut self.inner {
            Inner::Child(child) => child.kill(),
            #[cfg(windows)]
            Inner::Windows(process) => process.kill(),
        }
    }
}

/// What this host can currently provide, discovered at runtime.
///
/// The Windows account path is the only place a backend needs provisioning, so
/// every other platform reports the default.
#[must_use]
pub fn availability() -> Availability {
    #[cfg(windows)]
    {
        mkbox_windows::availability()
    }
    #[cfg(not(windows))]
    {
        Availability::default()
    }
}

/// Install the Windows egress fence for the provisioned account.
///
/// # Errors
///
/// Returns the IO error when the account is missing or the fence cannot be
/// installed.
#[cfg(windows)]
pub fn install_fence(allow_loopback: bool) -> io::Result<()> {
    mkbox_windows::wfp::install_for_account(
        mkbox_windows::wfp::DEFAULT_PROXY_PORT_RANGE,
        allow_loopback,
    )
}

/// Remove the Windows egress fence.
///
/// # Errors
///
/// Returns the IO error when the fence cannot be removed.
#[cfg(windows)]
pub fn uninstall_fence() -> io::Result<usize> {
    mkbox_windows::wfp::uninstall()
}

/// Run the restricted runner stage: start `program` under a write-restricted
/// token of the current user.
///
/// # Errors
///
/// Returns the IO error when the token or the process cannot be created.
#[cfg(windows)]
pub fn run_restricted(program: &str, args: &[String], cwd: &std::path::Path) -> io::Result<u32> {
    mkbox_windows::run_restricted_child(program, args, cwd)
}

/// Run `command` with no sandbox at all.
///
/// This is the widened path an approval retry uses when a confinement refuses a
/// step. The command keeps its environment and working directory, but no
/// backend restricts it.
///
/// # Errors
///
/// Returns the IO error from spawning the process.
pub fn run_unsandboxed(command: &Command) -> io::Result<Child> {
    let mut process = std::process::Command::new(&command.program);
    process.args(&command.args);
    if !command.cwd.as_os_str().is_empty() {
        process.current_dir(&command.cwd);
    }
    if command.clear_env {
        process.env_clear();
    }
    for name in &command.env_remove {
        process.env_remove(name);
    }
    process.envs(command.env.iter().map(|(key, value)| (key, value)));
    process.spawn()
}

/// Spawn `command` under `policy`.
///
/// `selection` picks the backend, `platform` is the OS to target, and
/// `availability` says what the host can currently provide.
///
/// # Errors
///
/// Returns an error from backend resolution, and
/// [`SandboxError::BackendUnavailable`] when the chosen backend is not
/// implemented on this platform yet.
pub fn spawn(
    policy: &SandboxPolicy,
    command: &Command,
    selection: BackendSelection,
    platform: Platform,
    availability: Availability,
    options: &BackendOptions,
) -> Result<SandboxedProcess> {
    let resolution = resolve(selection, platform, availability, policy)?;

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        let context = mkbox_core::ResolveContext::new(command.cwd.clone());
        let resolved = mkbox_core::resolve_policy(policy, &context)?;
        let violations = Arc::new(Mutex::new(Vec::new()));
        let range = Some(options.windows.proxy_port_range);
        let proxy_port = start_proxy(&resolved.network, &violations, command.id.clone(), range)
            .map_err(|error| {
                SandboxError::Spawn(format!("could not start the network proxy: {error}"))
            })?;
        dispatch(
            &resolved, command, resolution, options, proxy_port, violations,
        )
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (policy, command, options);
        Err(SandboxError::BackendUnavailable {
            backend: format!("{:?}", resolution.tier),
            reason: format!(
                "not implemented on this platform yet (cannot run {})",
                command.program
            ),
        })
    }
}

/// A network proxy shared by the commands in a session.
///
/// Building a session starts the proxy once, so repeated commands against the
/// same network policy do not each pay for a new listener.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[derive(Debug)]
pub struct Session {
    port: Option<u16>,
    violations: Arc<Mutex<Vec<Violation>>>,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl Session {
    /// Start the session's proxy for `network`.
    ///
    /// # Errors
    ///
    /// Returns the IO error when the proxy cannot bind.
    pub fn new(network: &NetworkPolicy) -> io::Result<Self> {
        let violations = Arc::new(Mutex::new(Vec::new()));
        let port = start_proxy(network, &violations, None, None)?;
        Ok(Self { port, violations })
    }

    /// The loopback port the proxy listens on, if the network allows a domain.
    #[must_use]
    pub fn proxy_port(&self) -> Option<u16> {
        self.port
    }

    /// The refusals this session's proxy has recorded so far.
    #[must_use]
    pub fn violations(&self) -> Vec<Violation> {
        self.violations
            .lock()
            .map(|list| list.clone())
            .unwrap_or_default()
    }

    /// Spawn a command against this session's proxy.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`spawn`].
    pub fn spawn(
        &self,
        policy: &SandboxPolicy,
        command: &Command,
        selection: BackendSelection,
        platform: Platform,
        availability: Availability,
        options: &BackendOptions,
    ) -> Result<SandboxedProcess> {
        let resolution = resolve(selection, platform, availability, policy)?;
        let context = mkbox_core::ResolveContext::new(command.cwd.clone());
        let resolved = mkbox_core::resolve_policy(policy, &context)?;
        dispatch(
            &resolved,
            command,
            resolution,
            options,
            self.port,
            Arc::clone(&self.violations),
        )
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn violation_sink(
    store: &Arc<Mutex<Vec<Violation>>>,
    id: Option<String>,
) -> mkbox_net::ViolationSink {
    let store = Arc::clone(store);
    Arc::new(move |host: &str, port: u16, reason| {
        if let Ok(mut list) = store.lock() {
            list.push(Violation {
                host: host.to_owned(),
                port,
                reason: reason_label(reason).to_owned(),
                id: id.clone(),
            });
        }
    })
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn reason_label(reason: mkbox_net::DenyReason) -> &'static str {
    match reason {
        mkbox_net::DenyReason::Denied => "denied",
        mkbox_net::DenyReason::NotAllowed => "not-allowed",
    }
}

/// Start a proxy for a network policy, when it allows any domain.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn start_proxy(
    network: &NetworkPolicy,
    violations: &Arc<Mutex<Vec<Violation>>>,
    id: Option<String>,
    range: Option<(u16, u16)>,
) -> io::Result<Option<u16>> {
    if network.allowed_domains.is_empty() {
        return Ok(None);
    }
    let policy = mkbox_net::ProxyPolicy::new(network.clone())
        .with_violations(violation_sink(violations, id));

    #[cfg(windows)]
    {
        let range = range.unwrap_or((60080, 60089));
        if range.0 > range.1 || range.1 - range.0 > 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the proxy port range must be ordered and at most 64 wide",
            ));
        }
        mkbox_net::Proxy::spawn_in_range(policy, range).map(Some)
    }

    #[cfg(not(windows))]
    {
        let _ = range;
        mkbox_net::Proxy::spawn_loopback(policy).map(Some)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn dispatch(
    resolved: &SandboxPolicy,
    command: &Command,
    resolution: Resolution,
    options: &BackendOptions,
    proxy_port: Option<u16>,
    violations: Arc<Mutex<Vec<Violation>>>,
) -> Result<SandboxedProcess> {
    #[cfg(target_os = "linux")]
    if resolution.tier == Tier::LinuxBwrap {
        return spawn_linux(
            resolved, command, resolution, options, proxy_port, violations,
        );
    }

    #[cfg(target_os = "macos")]
    if resolution.tier == Tier::MacosSeatbelt {
        return spawn_macos(
            resolved, command, resolution, options, proxy_port, violations,
        );
    }

    #[cfg(windows)]
    if matches!(
        resolution.tier,
        Tier::WindowsElevated | Tier::WindowsRestricted
    ) {
        return spawn_windows(
            resolved, command, resolution, options, proxy_port, violations,
        );
    }

    let _ = (resolved, options, proxy_port, violations);
    Err(SandboxError::BackendUnavailable {
        backend: format!("{:?}", resolution.tier),
        reason: format!(
            "not implemented on this platform yet (cannot run {})",
            command.program
        ),
    })
}

#[cfg(target_os = "linux")]
fn spawn_linux(
    resolved: &SandboxPolicy,
    command: &Command,
    resolution: Resolution,
    options: &BackendOptions,
    proxy_port: Option<u16>,
    violations: Arc<Mutex<Vec<Violation>>>,
) -> Result<SandboxedProcess> {
    let bridge = match proxy_port {
        Some(port) => Some(start_bridge(port).map_err(|error| {
            SandboxError::Spawn(format!("could not start the network bridge: {error}"))
        })?),
        None => None,
    };
    let proxy = bridge.as_ref().map(|bridge| mkbox_linux::ProxySocket {
        host_path: bridge.socket.clone(),
        sandbox_path: bridge.sandbox_socket.clone(),
        port: bridge.relay_port,
    });
    let bwrap = mkbox_linux::BwrapOptions {
        bwrap: options
            .linux
            .bwrap_path
            .clone()
            .unwrap_or_else(|| std::path::PathBuf::from("bwrap")),
        apply_helper: mkbox_linux::locate_apply_helper(),
        proxy,
    };
    let prepared = mkbox_linux::prepare(resolved, command, &bwrap)?;
    let mut process = spawn_prepared(&prepared, &command.cwd, resolution)?;
    process.bridge = bridge;
    process.violations = violations;
    Ok(process)
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct NetworkBridge {
    socat: Child,
    dir: std::path::PathBuf,
    socket: std::path::PathBuf,
    sandbox_socket: String,
    relay_port: u16,
}

#[cfg(target_os = "linux")]
impl Drop for NetworkBridge {
    fn drop(&mut self) {
        let _ = self.socat.kill();
        let _ = self.socat.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(target_os = "linux")]
fn start_bridge(host_port: u16) -> io::Result<NetworkBridge> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let dir = std::env::temp_dir().join(format!("mkbox-proxy-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let socket = dir.join("proxy.sock");

    let socat = std::process::Command::new("socat")
        .arg(format!("UNIX-LISTEN:{},fork,reuseaddr", socket.display()))
        .arg(format!("TCP:127.0.0.1:{host_port}"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    if !socket.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "socat did not create the proxy socket",
        ));
    }

    Ok(NetworkBridge {
        socat,
        dir,
        socket,
        sandbox_socket: "/dev/mkbox-proxy.sock".to_owned(),
        relay_port: 3128,
    })
}

#[cfg(target_os = "macos")]
fn spawn_macos(
    resolved: &SandboxPolicy,
    command: &Command,
    resolution: Resolution,
    options: &BackendOptions,
    proxy_port: Option<u16>,
    violations: Arc<Mutex<Vec<Violation>>>,
) -> Result<SandboxedProcess> {
    let prepared = mkbox_macos::prepare(resolved, command, proxy_port, &options.macos)?;
    let mut process = spawn_prepared(&prepared, &command.cwd, resolution)?;
    process.violations = violations;
    Ok(process)
}

#[cfg(windows)]
fn spawn_windows(
    resolved: &SandboxPolicy,
    command: &Command,
    resolution: Resolution,
    options: &BackendOptions,
    proxy_port: Option<u16>,
    violations: Arc<Mutex<Vec<Violation>>>,
) -> Result<SandboxedProcess> {
    let _ = options;
    let mut env = command.env.clone();
    if let Some(port) = proxy_port {
        let url = format!("http://127.0.0.1:{port}");
        for key in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
            env.push((key.to_owned(), url.clone()));
        }
    }
    let (program, args) = if resolution.tier == Tier::WindowsRestricted {
        let runner = std::env::current_exe().map_err(|error| {
            SandboxError::Spawn(format!("could not find the restricted runner: {error}"))
        })?;
        let mut args = vec!["--runner".to_owned(), command.program.clone()];
        args.extend(command.args.iter().cloned());
        (runner.to_string_lossy().into_owned(), args)
    } else {
        (command.program.clone(), command.args.clone())
    };
    let process = mkbox_windows::spawn(
        &resolved.filesystem,
        &program,
        &args,
        &env,
        &command.env_remove,
        command.clear_env,
        &command.cwd,
    )
    .map_err(|error| SandboxError::Spawn(format!("could not run {}: {error}", command.program)))?;
    Ok(SandboxedProcess {
        resolution,
        inner: Inner::Windows(process),
        violations,
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn spawn_prepared(
    prepared: &mkbox_core::PreparedCommand,
    cwd: &std::path::Path,
    resolution: Resolution,
) -> Result<SandboxedProcess> {
    let mut command = std::process::Command::new(&prepared.program);
    command.args(&prepared.args).current_dir(cwd);
    if prepared.clear_env {
        command.env_clear();
    }
    for name in &prepared.env_remove {
        command.env_remove(name);
    }
    command.envs(prepared.env.iter().map(|(key, value)| (key, value)));
    command
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let child = command.spawn().map_err(|error| {
        SandboxError::Spawn(format!(
            "could not run {}: {error}",
            prepared.program.display()
        ))
    })?;
    Ok(SandboxedProcess {
        resolution,
        inner: Inner::Child(child),
        violations: Arc::new(Mutex::new(Vec::new())),
        #[cfg(target_os = "linux")]
        bridge: None,
    })
}
