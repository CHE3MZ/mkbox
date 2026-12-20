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
enum Inner {
    /// A child from the standard library.
    #[cfg_attr(windows, allow(dead_code))]
    Child(Child),
    /// A process running under a pseudo-terminal.
    #[cfg(unix)]
    Pty(PtyProcess),
    /// A process running under the Windows sandbox.
    #[cfg(windows)]
    Windows(mkbox_windows::SandboxProcess),
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Child(_) => formatter.write_str("Child"),
            #[cfg(unix)]
            Self::Pty(_) => formatter.write_str("Pty"),
            #[cfg(windows)]
            Self::Windows(_) => formatter.write_str("Windows"),
        }
    }
}

/// A process attached to a pseudo-terminal.
#[cfg(unix)]
struct PtyProcess {
    child: Box<dyn portable_pty::Child + Send + Sync>,
    master: Box<dyn portable_pty::MasterPty + Send>,
}

/// Convert a `portable-pty` exit status into the standard-library one.
#[cfg(unix)]
fn standard_status(status: &portable_pty::ExitStatus) -> ExitStatus {
    use std::os::unix::process::ExitStatusExt;
    let code = i32::try_from((status.exit_code() & 0xFF) << 8).unwrap_or(0);
    ExitStatus::from_raw(code)
}

/// The completed result of a sandboxed command run to completion.
#[derive(Debug)]
pub struct Output {
    /// How the command exited.
    pub status: ExitStatus,
    /// What the command wrote to standard output.
    pub stdout: Vec<u8>,
    /// What the command wrote to standard error. On Windows the backends merge
    /// both streams into one, so this stays empty there.
    pub stderr: Vec<u8>,
}

impl Output {
    /// Whether the command exited successfully.
    #[must_use]
    pub fn success(&self) -> bool {
        self.status.success()
    }

    /// The process exit code, when it exited with one.
    #[must_use]
    pub fn exit_code(&self) -> Option<i32> {
        self.status.code()
    }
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
            #[cfg(unix)]
            Inner::Pty(pty) => pty.child.process_id().unwrap_or(0),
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
            #[cfg(unix)]
            Inner::Pty(_) => None,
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
            #[cfg(unix)]
            Inner::Pty(pty) => pty
                .child
                .try_wait()
                .map(|status| status.map(|status| standard_status(&status))),
            #[cfg(windows)]
            Inner::Windows(process) => process.try_wait(),
        }
    }

    /// Take the reader for the process's combined output, on backends that
    /// capture it into one stream.
    pub fn take_output(&mut self) -> Option<std::fs::File> {
        match &mut self.inner {
            Inner::Child(_) => None,
            #[cfg(unix)]
            Inner::Pty(_) => None,
            #[cfg(windows)]
            Inner::Windows(process) => process.take_output(),
        }
    }

    /// Take the reader for a pseudo-terminal's output, when one was used.
    #[cfg(unix)]
    pub fn take_reader(&mut self) -> Option<Box<dyn std::io::Read + Send>> {
        match &mut self.inner {
            Inner::Pty(pty) => pty.master.try_clone_reader().ok(),
            Inner::Child(_) => None,
        }
    }

    /// Take the writer for a pseudo-terminal's input, when one was used.
    #[cfg(unix)]
    pub fn take_writer(&mut self) -> Option<Box<dyn std::io::Write + Send>> {
        match &mut self.inner {
            Inner::Pty(pty) => pty.master.take_writer().ok(),
            Inner::Child(_) => None,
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
            #[cfg(unix)]
            Inner::Pty(pty) => pty.child.wait().map(|status| standard_status(&status)),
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
            #[cfg(unix)]
            Inner::Pty(pty) => pty.child.kill(),
            #[cfg(windows)]
            Inner::Windows(process) => process.kill(),
        }
    }

    /// Wait for the process and collect its output.
    ///
    /// On Windows the standard error is merged into the output, because that
    /// backend hands back one combined stream. Everywhere else the two streams
    /// are reported separately.
    ///
    /// # Errors
    ///
    /// Returns the IO error from reading the output or waiting.
    pub fn wait_with_output(&mut self) -> io::Result<Output> {
        match &mut self.inner {
            Inner::Child(child) => {
                let stdout = child.stdout.take().map(spawn_reader);
                let stderr = child.stderr.take().map(spawn_reader);
                let status = child.wait()?;
                Ok(Output {
                    status,
                    stdout: join_output(stdout),
                    stderr: join_output(stderr),
                })
            }
            #[cfg(unix)]
            Inner::Pty(pty) => {
                let stdout = pty.master.try_clone_reader().ok().map(spawn_reader);
                let status = pty.child.wait().map(|status| standard_status(&status))?;
                Ok(Output {
                    status,
                    stdout: join_output(stdout),
                    stderr: Vec::new(),
                })
            }
            #[cfg(windows)]
            Inner::Windows(process) => {
                let stdout = process.take_output().map(spawn_reader);
                let status = process.wait()?;
                Ok(Output {
                    status,
                    stdout: join_output(stdout),
                    stderr: Vec::new(),
                })
            }
        }
    }
}

/// Read a stream to completion on its own thread.
fn spawn_reader<R: std::io::Read + Send + 'static>(
    mut reader: R,
) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = reader.read_to_end(&mut buffer);
        buffer
    })
}

/// Collect a reader thread's bytes.
fn join_output(thread: Option<std::thread::JoinHandle<Vec<u8>>>) -> Vec<u8> {
    thread
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default()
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

/// Run `command` under `policy` to completion and capture its output.
///
/// This is [`spawn`] plus [`SandboxedProcess::wait_with_output`]. On Windows the
/// standard error is merged into [`Output::stdout`]; everywhere else the two
/// streams are reported separately.
///
/// # Errors
///
/// Returns the same errors as [`spawn`], and [`SandboxError::Spawn`] when the
/// output cannot be collected.
pub fn run(
    policy: &SandboxPolicy,
    command: &Command,
    selection: BackendSelection,
    platform: Platform,
    availability: Availability,
    options: &BackendOptions,
) -> Result<Output> {
    let mut process = spawn(policy, command, selection, platform, availability, options)?;
    process
        .wait_with_output()
        .map_err(|error| SandboxError::Spawn(format!("collecting output: {error}")))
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

    /// Run a command against this session's proxy and capture its output.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Session::spawn`], and
    /// [`SandboxError::Spawn`] when the output cannot be collected.
    pub fn run(
        &self,
        policy: &SandboxPolicy,
        command: &Command,
        selection: BackendSelection,
        platform: Platform,
        availability: Availability,
        options: &BackendOptions,
    ) -> Result<Output> {
        let mut process =
            self.spawn(policy, command, selection, platform, availability, options)?;
        process
            .wait_with_output()
            .map_err(|error| SandboxError::Spawn(format!("collecting output: {error}")))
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
        Tier::WindowsElevated | Tier::WindowsRestricted | Tier::WindowsPsec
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
        landlock: options.linux.landlock,
        allow_nested_user_namespaces: options.linux.allow_nested_user_namespaces,
    };
    let prepared = mkbox_linux::prepare(resolved, command, &bwrap)?;
    let mut process = spawn_prepared(&prepared, &command.cwd, resolution, options.pty)?;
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
    let mut process = spawn_prepared(&prepared, &command.cwd, resolution, options.pty)?;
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
    if options.pty {
        return Err(SandboxError::Spawn(
            "a pseudo-terminal is not available on the windows account path yet".to_owned(),
        ));
    }
    if resolution.tier == Tier::WindowsElevated {
        let configured = options.windows.proxy_port_range;
        match mkbox_windows::wfp::installed_range() {
            Some(installed) if installed == configured => {}
            Some(installed) => {
                return Err(SandboxError::InvalidPolicy(format!(
                    "the configured proxy range {configured:?} does not match the installed fence {installed:?}; re-run --setup"
                )));
            }
            None => {
                return Err(SandboxError::InvalidPolicy(
                    "the egress fence has no recorded proxy range; re-run --setup".to_owned(),
                ));
            }
        }
    }
    let mut env = command.env.clone();
    if let Some(port) = proxy_port {
        let url = format!("http://127.0.0.1:{port}");
        for key in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
            env.push((key.to_owned(), url.clone()));
        }
    }
    if resolution.tier == Tier::WindowsPsec {
        let proxy_url = proxy_port.map(|port| format!("http://127.0.0.1:{port}"));
        let spec = mkbox_windows::psec::build(resolved, proxy_url.as_deref());
        let process = mkbox_windows::psec::spawn(
            &spec,
            &command.program,
            &command.args,
            &env,
            &command.env_remove,
            command.clear_env,
            &command.cwd,
        )
        .map_err(|error| {
            SandboxError::Spawn(format!("could not run {}: {error}", command.program))
        })?;
        return Ok(SandboxedProcess {
            resolution,
            inner: Inner::Windows(process),
            violations,
        });
    }
    let process = if resolution.tier == Tier::WindowsRestricted {
        mkbox_windows::spawn_restricted(
            &resolved.filesystem,
            &command.program,
            &command.args,
            &env,
            &command.env_remove,
            command.clear_env,
            &command.cwd,
        )
    } else {
        mkbox_windows::spawn(
            &resolved.filesystem,
            &command.program,
            &command.args,
            &env,
            &command.env_remove,
            command.clear_env,
            &command.cwd,
            options.windows.logon_with_profile,
        )
    }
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
    pty: bool,
) -> Result<SandboxedProcess> {
    if pty {
        return spawn_pty_process(prepared, cwd, resolution);
    }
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

/// Run the launcher under a pseudo-terminal.
#[cfg(unix)]
fn spawn_pty_process(
    prepared: &mkbox_core::PreparedCommand,
    cwd: &std::path::Path,
    resolution: Resolution,
) -> Result<SandboxedProcess> {
    let pty_system = portable_pty::native_pty_system();
    let size = portable_pty::PtySize {
        rows: 24,
        cols: 80,
        pixel_width: 0,
        pixel_height: 0,
    };
    let pair = pty_system.openpty(size).map_err(|error| {
        SandboxError::Spawn(format!("could not open a pseudo-terminal: {error}"))
    })?;

    let mut builder = portable_pty::CommandBuilder::new(&prepared.program);
    builder.args(&prepared.args);
    builder.cwd(cwd);
    if prepared.clear_env {
        builder.env_clear();
    }
    for name in &prepared.env_remove {
        builder.env_remove(name);
    }
    for (key, value) in &prepared.env {
        builder.env(key, value);
    }

    let child = pair.slave.spawn_command(builder).map_err(|error| {
        SandboxError::Spawn(format!(
            "could not run {}: {error}",
            prepared.program.display()
        ))
    })?;
    drop(pair.slave);
    Ok(SandboxedProcess {
        resolution,
        inner: Inner::Pty(PtyProcess {
            child,
            master: pair.master,
        }),
        violations: Arc::new(Mutex::new(Vec::new())),
        #[cfg(target_os = "linux")]
        bridge: None,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::spawn_pty_process;
    use mkbox_core::{PreparedCommand, Resolution, Tier};
    use std::io::Read;

    #[test]
    fn a_pty_process_reports_output_and_status() {
        let prepared = PreparedCommand {
            program: std::path::PathBuf::from("/bin/sh"),
            args: vec!["-c".to_owned(), "printf pty-ok; exit 3".to_owned()],
            env: Vec::new(),
            env_remove: Vec::new(),
            clear_env: false,
        };
        let resolution = Resolution {
            tier: Tier::LinuxBwrap,
            capabilities: Tier::LinuxBwrap.capabilities(),
            degraded: Vec::new(),
        };
        let mut process = spawn_pty_process(&prepared, std::path::Path::new("/"), resolution)
            .expect("spawn under a pty");
        let mut reader = process.take_reader().expect("pty reader");
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(count) => buffer.extend_from_slice(&chunk[..count]),
            }
        }
        let text = String::from_utf8_lossy(&buffer);
        let status = process.wait().expect("wait");
        assert!(text.contains("pty-ok"), "captured: {text:?}");
        assert_eq!(status.code(), Some(3));
    }

    #[test]
    fn a_pty_wait_with_output_collects_output() {
        let prepared = PreparedCommand {
            program: std::path::PathBuf::from("/bin/sh"),
            args: vec!["-c".to_owned(), "printf pty-ok; exit 3".to_owned()],
            env: Vec::new(),
            env_remove: Vec::new(),
            clear_env: false,
        };
        let resolution = Resolution {
            tier: Tier::LinuxBwrap,
            capabilities: Tier::LinuxBwrap.capabilities(),
            degraded: Vec::new(),
        };
        let mut process = spawn_pty_process(&prepared, std::path::Path::new("/"), resolution)
            .expect("spawn under a pty");
        let output = process.wait_with_output().expect("wait with output");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("pty-ok"),
            "captured: {:?}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(!output.success());
        assert_eq!(output.exit_code(), Some(3));
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos", windows)))]
mod sink_tests {
    use super::violation_sink;
    use std::sync::{Arc, Mutex};

    #[test]
    fn a_violation_sink_records_each_refusal() {
        let store = Arc::new(Mutex::new(Vec::new()));
        let sink = violation_sink(&store, Some("tool".to_owned()));
        sink("denied.example", 443, mkbox_net::DenyReason::Denied);
        sink("blocked.example", 80, mkbox_net::DenyReason::NotAllowed);
        let list = store.lock().expect("lock");
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].host, "denied.example");
        assert_eq!(list[0].port, 443);
        assert_eq!(list[0].reason, "denied");
        assert_eq!(list[0].id.as_deref(), Some("tool"));
        assert_eq!(list[1].reason, "not-allowed");
    }
}
