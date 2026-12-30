//! Run a process inside the Windows sandbox.
//!
//! The elevated path runs as the provisioned account. The restricted path runs
//! account-free under a write-restricted token of the current user.

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::os::windows::process::ExitStatusExt;
use std::path::Path;
use std::process::ExitStatus;
use std::ptr;

use mkbox_core::{FilesystemPolicy, ResolvedCommand};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Console::{GetStdHandle, STD_INPUT_HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, CreateProcessWithLogonW,
    GetExitCodeProcess, GetProcessId, INFINITE, LOGON_WITH_PROFILE, PROCESS_INFORMATION,
    ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOW, WaitForSingleObject,
};

use crate::acl::Sid;
use crate::credentials::{self, SandboxCredentials};
use crate::desktop::PrivateDesktop;
use crate::fs;
use crate::token::RestrictedToken;

/// A process started as the sandbox account.
///
/// The process runs in a kill-on-close job object and on a private desktop, so
/// dropping this value closes the job and takes the whole tree with it.
#[derive(Debug)]
pub struct SandboxProcess {
    process: HANDLE,
    job: HANDLE,
    output: Option<std::fs::File>,
    _desktop: Option<PrivateDesktop>,
    _environment: Option<crate::psec::Environment>,
}

impl SandboxProcess {
    /// Build a process handle from its parts.
    pub(crate) fn new(
        process: HANDLE,
        job: HANDLE,
        output: Option<std::fs::File>,
        desktop: Option<PrivateDesktop>,
        environment: Option<crate::psec::Environment>,
    ) -> Self {
        Self {
            process,
            job,
            output,
            _desktop: desktop,
            _environment: environment,
        }
    }
}

/// A sendable handle that terminates a sandbox job object.
#[derive(Debug)]
pub struct JobGuard(HANDLE);

// SAFETY: the job handle remains owned by the SandboxProcess for its lifetime,
// and TerminateJobObject is safe to call from another thread.
unsafe impl Send for JobGuard {}

impl JobGuard {
    /// Terminate the job and every process in it.
    pub fn terminate(&self) {
        // SAFETY: the job handle is valid.
        let _ = unsafe { TerminateJobObject(self.0, 1) };
    }
}

impl SandboxProcess {
    /// A sendable guard for cancelling the process tree from another thread.
    #[must_use]
    pub fn cancellation_guard(&self) -> JobGuard {
        JobGuard(self.job)
    }

    /// The process id.
    #[must_use]
    pub fn id(&self) -> u32 {
        // SAFETY: the process handle is valid.
        unsafe { GetProcessId(self.process) }
    }

    /// Wait for the process to exit.
    ///
    /// # Errors
    ///
    /// Returns the last operating system error when the exit code cannot be
    /// read.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        // SAFETY: the process handle is valid and the wait is bounded by INFINITE or zero.
        unsafe { WaitForSingleObject(self.process, INFINITE) };
        let mut code = 0u32;
        // SAFETY: the process handle is valid and the code out-pointer is writable.
        if unsafe { GetExitCodeProcess(self.process, &raw mut code) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(ExitStatus::from_raw(code))
    }

    /// Check whether the process has exited, without blocking.
    ///
    /// # Errors
    ///
    /// Returns the last operating system error when the exit code cannot be
    /// read.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        // SAFETY: the process handle is valid and the zero timeout returns immediately.
        match unsafe { WaitForSingleObject(self.process, 0) } {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => {
                let mut code = 0u32;
                // SAFETY: the process handle is valid and the code out-pointer is writable.
                if unsafe { GetExitCodeProcess(self.process, &raw mut code) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Some(ExitStatus::from_raw(code)))
            }
            _ => Err(io::Error::last_os_error()),
        }
    }

    /// Take the reader for the process's combined output, if it was captured.
    pub fn take_output(&mut self) -> Option<std::fs::File> {
        self.output.take()
    }

    /// Kill the process and everything it started.
    ///
    /// # Errors
    ///
    /// Returns the last operating system error when the job cannot be
    /// terminated.
    pub fn kill(&mut self) -> io::Result<()> {
        // SAFETY: the job handle is valid.
        if unsafe { TerminateJobObject(self.job, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for SandboxProcess {
    fn drop(&mut self) {
        // SAFETY: the handle was returned by a Win32 API and is owned by this code.
        unsafe {
            TerminateJobObject(self.job, 0);
            CloseHandle(self.process);
            CloseHandle(self.job);
        }
    }
}

/// Spawn `program` as the sandbox account after applying the filesystem policy.
///
/// The account and password come from the setup script. The policy is stamped
/// onto the account SID, then the process starts suspended on a private
/// desktop, joins a kill-on-close job object, and resumes. `with_profile`
/// loads the account's profile for the launch; it is off by default so the
/// launch does not create a profile directory.
///
/// # Errors
///
/// Returns [`io::ErrorKind::NotFound`] when the sandbox account has not been
/// provisioned, and the last operating system error when the account SID, an
/// access change, the desktop, the job, or the process cannot be created.
#[expect(clippy::too_many_arguments)]
pub fn spawn(
    filesystem: &FilesystemPolicy,
    program: &str,
    args: &[String],
    env: &[(String, String)],
    env_remove: &[String],
    clear_env: bool,
    cwd: &Path,
    with_profile: bool,
    runner: &Path,
    chunked_env: bool,
) -> io::Result<SandboxProcess> {
    let credentials = credentials::read()?;
    let sid = Sid::from_account(&credentials.user)?;
    let capability = crate::capability::current()?;
    fs::apply_writes(filesystem, &capability)?;
    fs::apply_writes(filesystem, &sid)?;
    fs::apply_reads(filesystem, &sid)?;
    crate::desktop::grant_on_window_station(&sid)?;
    let mut desktop = PrivateDesktop::create()?;
    let (output, write) = create_output_pipe()?;
    let runner_args = runner_args(&capability, program, args, chunked_env)?;
    let runner_program = runner.display().to_string();
    let encoded = if chunked_env {
        crate::launch_environment::encode(env)
    } else {
        env.to_vec()
    };
    let launched = launch(
        &runner_program,
        &runner_args,
        cwd,
        &encoded,
        env_remove,
        clear_env,
        write,
        &credentials,
        &mut desktop,
        with_profile,
    );
    // SAFETY: the handle was returned by a Win32 API and is owned by this code.
    unsafe { CloseHandle(write) };
    let (process, job) = launched?;
    Ok(SandboxProcess::new(
        process,
        job,
        Some(output),
        Some(desktop),
        None,
    ))
}

pub(crate) fn create_output_pipe() -> io::Result<(std::fs::File, HANDLE)> {
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: 1,
    };
    let mut read: HANDLE = ptr::null_mut();
    let mut write: HANDLE = ptr::null_mut();
    // SAFETY: the security attributes and both handle out-pointers are valid.
    if unsafe { CreatePipe(&raw mut read, &raw mut write, &raw mut attributes, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the handle was returned by CreatePipe and is now owned by the File.
    let file = unsafe { std::fs::File::from_raw_handle(read) };
    Ok((file, write))
}

/// Spawn `program` as the sandbox account and wait for it.
///
/// # Errors
///
/// Returns the same errors as [`spawn`].
pub fn run_as_sandbox(
    filesystem: &FilesystemPolicy,
    program: &str,
    args: &[String],
    cwd: &Path,
) -> io::Result<u32> {
    let runner = std::env::current_exe()?;
    let mut process = spawn(
        filesystem,
        program,
        args,
        &[],
        &[],
        false,
        cwd,
        false,
        &runner,
        false,
    )?;
    Ok(process.wait()?.code().unwrap_or(1).cast_unsigned())
}

/// Spawn `program` under a write-restricted token of the current user.
///
/// This is the account-free restricted tier: it needs no provisioned account.
/// The filesystem policy is stamped onto a stable capability SID, the token is
/// restricted to that SID for writes, this process is locked against the child,
/// and the target starts on a private desktop in a kill-on-close job object.
///
/// Only the policy's write rules take effect; reads stay open, so a policy that
/// denies reads reports that as a degraded guarantee.
///
/// # Errors
///
/// Returns the last operating system error when the capability, the token, the
/// lockdown, the desktop, the job, or the process cannot be created.
#[expect(clippy::too_many_arguments)]
pub fn spawn_restricted(
    filesystem: &FilesystemPolicy,
    program: &str,
    args: &[String],
    env: &[(String, String)],
    env_remove: &[String],
    clear_env: bool,
    cwd: &Path,
    chunked_env: bool,
) -> io::Result<SandboxProcess> {
    let capability = crate::capability::current()?;
    fs::apply_writes(filesystem, &capability)?;
    let token = RestrictedToken::create(&capability)?;
    crate::protect::deny_for_sandbox(&capability)?;
    let mut desktop = PrivateDesktop::create()?;
    let (output, write) = create_output_pipe()?;
    let encoded = if chunked_env {
        crate::launch_environment::encode(env)
    } else {
        env.to_vec()
    };
    let launched = launch_restricted(
        &token,
        program,
        args,
        cwd,
        &encoded,
        env_remove,
        clear_env,
        write,
        &mut desktop,
    );
    // SAFETY: the handle was returned by a Win32 API and is owned by this code.
    unsafe { CloseHandle(write) };
    let (process, job) = launched?;
    Ok(SandboxProcess::new(
        process,
        job,
        Some(output),
        Some(desktop),
        None,
    ))
}

#[expect(clippy::too_many_arguments)]
fn launch_restricted(
    token: &RestrictedToken,
    program: &str,
    args: &[String],
    cwd: &Path,
    env: &[(String, String)],
    env_remove: &[String],
    clear_env: bool,
    output: HANDLE,
    desktop: &mut PrivateDesktop,
) -> io::Result<(HANDLE, HANDLE)> {
    let (application, mut command) = launch_parts(&mkbox_core::resolve_command(program, args));
    let directory: Vec<u16> = cwd
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let environment = environment_block(env, env_remove, clear_env);

    let job = create_job()?;

    // SAFETY: the standard handle constant is valid and the returned handle is used as-is.
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = u32::try_from(std::mem::size_of::<STARTUPINFOW>()).unwrap_or(u32::MAX);
    startup.dwFlags = STARTF_USESTDHANDLES;
    // SAFETY: token, command line, directory, startup info, and process info pointers are valid and null-terminated.
    startup.hStdInput = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    startup.hStdOutput = output;
    startup.hStdError = output;
    startup.lpDesktop = desktop.startup_desktop();
    // SAFETY: token, command line, directory, startup info, and process info pointers are valid and null-terminated.
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    // SAFETY: token, command line, directory, startup info, and process info pointers are valid and null-terminated.
    let created = unsafe {
        CreateProcessAsUserW(
            token.handle(),
            application.as_ref().map_or(ptr::null(), Vec::as_ptr),
            command.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            environment.as_ptr().cast(),
            directory.as_ptr(),
            &raw const startup,
            &raw mut info,
        )
    };
    if created == 0 {
        let error = io::Error::last_os_error();
        // SAFETY: the handle was returned by a Win32 API and is owned by this code.
        unsafe { CloseHandle(job) };
        return Err(error);
    }

    // SAFETY: the handle was returned by a Win32 API and is owned by this code.
    unsafe {
        AssignProcessToJobObject(job, info.hProcess);
        ResumeThread(info.hThread);
        CloseHandle(info.hThread);
    }
    Ok((info.hProcess, job))
}

#[expect(clippy::too_many_arguments)]
fn launch(
    program: &str,
    args: &[String],
    cwd: &Path,
    env: &[(String, String)],
    env_remove: &[String],
    clear_env: bool,
    output: HANDLE,
    credentials: &SandboxCredentials,
    desktop: &mut PrivateDesktop,
    with_profile: bool,
) -> io::Result<(HANDLE, HANDLE)> {
    let (application, mut command) = launch_parts(&mkbox_core::resolve_command(program, args));
    let directory: Vec<u16> = cwd
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let user: Vec<u16> = credentials
        .user
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let password: Vec<u16> = credentials
        .password
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let environment = environment_block(env, env_remove, clear_env);

    let job = create_job()?;

    // SAFETY: the standard handle constant is valid and the returned handle is used as-is.
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = u32::try_from(std::mem::size_of::<STARTUPINFOW>()).unwrap_or(u32::MAX);
    startup.dwFlags = STARTF_USESTDHANDLES;
    // SAFETY: user, password, command line, directory, startup info, and process info pointers are valid and null-terminated.
    startup.hStdInput = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    startup.hStdOutput = output;
    startup.hStdError = output;
    startup.lpDesktop = desktop.startup_desktop();
    // SAFETY: user, password, command line, directory, startup info, and process info pointers are valid and null-terminated.
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    // SAFETY: user, password, command line, directory, startup info, and process info pointers are valid and null-terminated.
    let created = unsafe {
        CreateProcessWithLogonW(
            user.as_ptr(),
            ptr::null(),
            password.as_ptr(),
            logon_flags(with_profile),
            application.as_ref().map_or(ptr::null(), Vec::as_ptr),
            command.as_mut_ptr(),
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            environment.as_ptr().cast(),
            directory.as_ptr(),
            ptr::addr_of!(startup),
            ptr::addr_of_mut!(info),
        )
    };
    if created == 0 {
        let error = io::Error::last_os_error();
        // SAFETY: the handle was returned by a Win32 API and is owned by this code.
        unsafe { CloseHandle(job) };
        return Err(error);
    }

    // SAFETY: the handle was returned by a Win32 API and is owned by this code.
    unsafe {
        AssignProcessToJobObject(job, info.hProcess);
        ResumeThread(info.hThread);
        CloseHandle(info.hThread);
    }
    Ok((info.hProcess, job))
}

/// The logon flags for the account launch.
///
/// Without the profile flag the account is not given a profile directory: the
/// target runs with the environment mkbox builds and nothing persists between
/// runs.
fn logon_flags(with_profile: bool) -> u32 {
    if with_profile { LOGON_WITH_PROFILE } else { 0 }
}

pub(crate) fn create_job() -> io::Result<HANDLE> {
    // SAFETY: the attributes pointer is null and the name is null.
    let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if job.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the job handle and extended limit info match the information class.
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let length = u32::try_from(std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
        .unwrap_or(u32::MAX);
    // SAFETY: the job handle and extended limit info match the information class.
    let configured = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            ptr::addr_of!(limits).cast(),
            length,
        )
    };
    if configured == 0 {
        let error = io::Error::last_os_error();
        // SAFETY: the handle was returned by a Win32 API and is owned by this code.
        unsafe { CloseHandle(job) };
        return Err(error);
    }
    Ok(job)
}

fn runner_args(
    capability: &Sid,
    program: &str,
    args: &[String],
    chunked_env: bool,
) -> io::Result<Vec<String>> {
    let mut result = vec![
        "--windows-command-runner".to_owned(),
        "--capability-sid".to_owned(),
        capability.to_string()?,
    ];
    if chunked_env {
        result.push("--chunked-env".to_owned());
    }
    result.push("--".to_owned());
    result.push(program.to_owned());
    result.extend(args.iter().cloned());
    Ok(result)
}

/// Build a UTF-16 environment block for a Win32 child process.
#[must_use]
pub fn environment_block(
    overrides: &[(String, String)],
    remove: &[String],
    clear: bool,
) -> Vec<u16> {
    let mut entries: Vec<(String, String)> = if clear {
        Vec::new()
    } else {
        std::env::vars_os()
            .map(|(key, value)| {
                (
                    key.to_string_lossy().into_owned(),
                    value.to_string_lossy().into_owned(),
                )
            })
            .collect()
    };
    entries.retain(|(name, _)| {
        !remove
            .iter()
            .any(|removed| removed.eq_ignore_ascii_case(name))
    });
    for (key, value) in overrides {
        if let Some(existing) = entries
            .iter_mut()
            .find(|(name, _)| name.eq_ignore_ascii_case(key))
        {
            existing.1.clone_from(value);
        } else {
            entries.push((key.clone(), value.clone()));
        }
    }
    entries.sort_by_key(|a| a.0.to_ascii_uppercase());

    let mut block = Vec::new();
    for (key, value) in entries {
        block.extend(format!("{key}={value}").encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

/// Build the application name and command line for a resolved command.
#[must_use]
pub fn launch_parts(resolved: &ResolvedCommand) -> (Option<Vec<u16>>, Vec<u16>) {
    match &resolved.command_line {
        Some(line) => (Some(wide_null(&resolved.program)), wide_null(line)),
        None => (
            None,
            wide_null(&build_command_line(&resolved.program, &resolved.args)),
        ),
    }
}

fn wide_null(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn build_command_line(program: &str, args: &[String]) -> String {
    let mut line = quote(program);
    for arg in args {
        line.push(' ');
        line.push_str(&quote(arg));
    }
    line
}

fn quote(value: &str) -> String {
    if !value.is_empty() && !value.contains([' ', '\t', '"']) {
        return value.to_owned();
    }
    let mut quoted = String::from('"');
    for character in value.chars() {
        if character == '"' {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use super::{Sid, environment_block, run_as_sandbox, runner_args, spawn_restricted};
    use mkbox_core::{FilesystemPolicy, PathEntry};

    fn system32() -> std::path::PathBuf {
        let root = std::env::var_os("SystemRoot").map_or_else(
            || std::path::PathBuf::from("C:\\Windows"),
            std::path::PathBuf::from,
        );
        root.join("System32")
    }

    fn tempdir() -> std::path::PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let path = std::env::temp_dir().join(format!("mkbox-restricted-{stamp}"));
        let _ = std::fs::create_dir_all(&path);
        path
    }

    #[test]
    fn the_account_output_reaches_the_reader() {
        if std::env::current_exe()
            .expect("current exe")
            .file_stem()
            .is_none_or(|name| name != "mkbox")
        {
            return;
        }
        let filesystem = FilesystemPolicy::default();
        let args = vec!["/C".to_owned(), "echo mkbox-capture".to_owned()];
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_owned());
        let cwd = std::path::Path::new(&root).join("System32");
        let mut process = match super::spawn(
            &filesystem,
            "cmd",
            &args,
            &[],
            &[],
            false,
            &cwd,
            false,
            &std::env::current_exe().expect("current exe"),
            false,
        ) {
            Ok(process) => process,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => panic!("the sandbox process failed to start: {error}"),
        };
        let mut output = process.take_output().expect("output reader");
        let mut text = String::new();
        std::io::Read::read_to_string(&mut output, &mut text).expect("read output");
        let _ = process.wait();
        assert!(text.contains("mkbox-capture"), "captured: {text:?}");
    }

    #[test]
    fn runner_args_carry_the_capability_and_command() {
        let capability = Sid::from_string("S-1-5-21-1-2-3-4").expect("sid");
        let args = runner_args(
            &capability,
            "cmd",
            &["/C".to_owned(), "echo hi".to_owned()],
            false,
        )
        .expect("runner args");
        assert_eq!(
            args,
            vec![
                "--windows-command-runner",
                "--capability-sid",
                "S-1-5-21-1-2-3-4",
                "--",
                "cmd",
                "/C",
                "echo hi",
            ]
        );
    }

    #[test]
    fn an_environment_block_overrides_and_terminates() {
        let block = environment_block(
            &[("HTTP_PROXY".to_owned(), "http://127.0.0.1:1".to_owned())],
            &[],
            false,
        );
        assert_eq!(block.last(), Some(&0));
        assert_eq!(block.get(block.len() - 2), Some(&0));
        let text = String::from_utf16_lossy(&block);
        assert!(text.contains("HTTP_PROXY=http://127.0.0.1:1"));
    }

    #[test]
    fn a_cleared_environment_block_keeps_only_overrides() {
        let block = environment_block(&[("ONLY".to_owned(), "1".to_owned())], &[], true);
        let text = String::from_utf16_lossy(&block);
        assert!(text.contains("ONLY=1"));
        assert!(!text.contains("SystemRoot="));
    }

    #[test]
    fn a_command_line_quotes_only_where_needed() {
        assert_eq!(
            super::build_command_line("cmd", &["/C".to_owned(), "exit 7".to_owned()]),
            "cmd /C \"exit 7\""
        );
        assert_eq!(
            super::build_command_line("prog", &["a b".to_owned()]),
            "prog \"a b\""
        );
        assert_eq!(
            super::build_command_line("prog", &[String::new()]),
            "prog \"\""
        );
        assert_eq!(
            super::build_command_line("prog", &["a\"b".to_owned()]),
            "prog \"a\\\"b\""
        );
    }

    #[test]
    fn the_sandbox_account_can_run_a_process() {
        if std::env::current_exe()
            .expect("current exe")
            .file_stem()
            .is_none_or(|name| name != "mkbox")
        {
            return;
        }
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_owned());
        let cwd = std::path::Path::new(&root).join("System32");
        let args = vec!["/C".to_owned(), "exit 7".to_owned()];
        match run_as_sandbox(&FilesystemPolicy::default(), "cmd", &args, &cwd) {
            Ok(code) => assert_eq!(code, 7),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("the sandbox process failed to start: {error}"),
        }
    }

    #[test]
    fn the_account_launch_creates_no_user_profile() {
        let Ok(credentials) = crate::credentials::read() else {
            return;
        };
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned());
        let profile = std::path::PathBuf::from(format!("{drive}\\Users")).join(&credentials.user);
        if profile.exists() {
            // A profile is already present, so a clean check is not possible.
            return;
        }

        let args = vec!["/C".to_owned(), "exit 0".to_owned()];
        let mut process = match super::spawn(
            &FilesystemPolicy::default(),
            "cmd",
            &args,
            &[],
            &[],
            false,
            &system32(),
            false,
            &std::env::current_exe().expect("current exe"),
            false,
        ) {
            Ok(process) => process,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => panic!("the sandbox process failed to start: {error}"),
        };
        let _ = process.wait();
        assert!(
            !profile.exists(),
            "the account launch created a profile at {}",
            profile.display()
        );
    }

    #[test]
    fn the_logon_flags_follow_the_option() {
        assert_eq!(super::logon_flags(false), 0);
        assert_eq!(
            super::logon_flags(true),
            windows_sys::Win32::System::Threading::LOGON_WITH_PROFILE
        );
    }

    #[test]
    fn the_account_free_sandbox_runs_a_process() {
        let args = vec!["/C".to_owned(), "echo mkbox-restricted".to_owned()];
        let mut process = spawn_restricted(
            &FilesystemPolicy::default(),
            "cmd",
            &args,
            &[],
            &[],
            false,
            &system32(),
            false,
        )
        .expect("the account free sandbox should start");
        let mut output = process.take_output().expect("output reader");
        let mut text = String::new();
        std::io::Read::read_to_string(&mut output, &mut text).expect("read output");
        let status = process.wait().expect("wait");
        assert!(text.contains("mkbox-restricted"), "captured: {text:?}");
        assert_eq!(status.code(), Some(0), "captured: {text:?}");
    }

    #[test]
    fn the_account_free_sandbox_blocks_writes_outside_the_allowed_path() {
        let root = tempdir();
        // The temp directory can carry broad grants, so seal the root to the
        // current user alone. Then the capability SID is the only restricting
        // group that could allow a write, which is exactly what is under test.
        seal(&root);
        let allowed = root.join("allowed");
        let denied = root.join("denied");
        std::fs::create_dir_all(&allowed).expect("allowed dir");
        std::fs::create_dir_all(&denied).expect("denied dir");
        let filesystem = FilesystemPolicy {
            allow_write: vec![PathEntry::Literal(allowed.clone())],
            ..FilesystemPolicy::default()
        };
        run_write(&filesystem, &allowed, "inside.txt");
        run_write(&filesystem, &denied, "outside.txt");
        assert!(
            allowed.join("inside.txt").exists(),
            "the allowed write did not land"
        );
        assert!(
            !denied.join("outside.txt").exists(),
            "the denied write landed"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Replace `path`'s access list with one that grants the current user only,
    /// breaking inheritance.
    fn seal(path: &std::path::Path) {
        use std::os::windows::ffi::OsStrExt;

        use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SE_FILE_OBJECT,
            SetNamedSecurityInfoW,
        };
        use windows_sys::Win32::Security::{
            ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
            PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        };

        use crate::acl::Sid;

        let user = Sid::current_user()
            .expect("current user")
            .to_string()
            .expect("sid string");
        let sddl: Vec<u16> = format!("D:P(A;OICI;FA;;;{user})")
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: the null pointer is used only for optional Win32 parameters.
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &raw mut descriptor,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(converted, 0, "convert the sealing sddl");

        let mut present = 0i32;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut defaulted = 0i32;
        // SAFETY: the descriptor pointer is valid and the ACL out-pointer is writable.
        unsafe {
            GetSecurityDescriptorDacl(
                descriptor,
                &raw mut present,
                &raw mut dacl,
                &raw mut defaulted,
            );
        }
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: the path is null-terminated and the ACL is valid.
        let status = unsafe {
            SetNamedSecurityInfoW(
                wide.as_ptr().cast_mut(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            )
        };
        // SAFETY: the pointer came from a Win32 LocalAlloc family function.
        unsafe { LocalFree(descriptor as HLOCAL) };
        assert_eq!(status, 0, "set the sealing dacl");
    }

    fn run_write(filesystem: &FilesystemPolicy, cwd: &std::path::Path, name: &str) {
        let args = vec!["/C".to_owned(), format!("echo data>{name}")];
        let mut process = spawn_restricted(filesystem, "cmd", &args, &[], &[], false, cwd, false)
            .expect("the write sandbox should start");
        if let Some(mut output) = process.take_output() {
            let mut text = String::new();
            let _ = std::io::Read::read_to_string(&mut output, &mut text);
        }
        let _ = process.wait();
    }
}
