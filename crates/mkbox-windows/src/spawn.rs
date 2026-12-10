//! Run a process as the provisioned sandbox account.

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::ExitStatusExt;
use std::path::Path;
use std::process::ExitStatus;
use std::ptr;

use mkbox_core::FilesystemPolicy;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, CreateProcessWithLogonW,
    GetExitCodeProcess, GetProcessId, INFINITE, LOGON_WITH_PROFILE, PROCESS_INFORMATION,
    ResumeThread, STARTUPINFOW, WaitForSingleObject,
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
    _desktop: PrivateDesktop,
}

impl SandboxProcess {
    /// The process id.
    #[must_use]
    pub fn id(&self) -> u32 {
        unsafe { GetProcessId(self.process) }
    }

    /// Wait for the process to exit.
    ///
    /// # Errors
    ///
    /// Returns the last operating system error when the exit code cannot be
    /// read.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        unsafe { WaitForSingleObject(self.process, INFINITE) };
        let mut code = 0u32;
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
        match unsafe { WaitForSingleObject(self.process, 0) } {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => {
                let mut code = 0u32;
                if unsafe { GetExitCodeProcess(self.process, &raw mut code) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Some(ExitStatus::from_raw(code)))
            }
            _ => Err(io::Error::last_os_error()),
        }
    }

    /// Kill the process and everything it started.
    ///
    /// # Errors
    ///
    /// Returns the last operating system error when the job cannot be
    /// terminated.
    pub fn kill(&mut self) -> io::Result<()> {
        if unsafe { TerminateJobObject(self.job, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for SandboxProcess {
    fn drop(&mut self) {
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
/// desktop, joins a kill-on-close job object, and resumes.
///
/// # Errors
///
/// Returns [`io::ErrorKind::NotFound`] when the sandbox account has not been
/// provisioned, and the last operating system error when the account SID, an
/// access change, the desktop, the job, or the process cannot be created.
#[allow(clippy::too_many_arguments)]
pub fn spawn(
    filesystem: &FilesystemPolicy,
    program: &str,
    args: &[String],
    env: &[(String, String)],
    env_remove: &[String],
    clear_env: bool,
    cwd: &Path,
) -> io::Result<SandboxProcess> {
    let credentials = credentials::read()?;
    let sid = Sid::from_account(&credentials.user)?;
    fs::apply(filesystem, &sid)?;
    grant_working_directory(cwd, &sid);
    crate::desktop::grant_on_window_station(&sid)?;
    let mut desktop = PrivateDesktop::create()?;
    let (process, job) = launch(
        program,
        args,
        cwd,
        env,
        env_remove,
        clear_env,
        &credentials,
        &mut desktop,
    )?;
    Ok(SandboxProcess {
        process,
        job,
        _desktop: desktop,
    })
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
    let mut process = spawn(filesystem, program, args, &[], &[], false, cwd)?;
    Ok(process.wait()?.code().unwrap_or(1).cast_unsigned())
}

/// Run `program` under a write-restricted token of the current user.
///
/// This is the runner stage for the restricted tier. The process calling it is
/// already the sandbox account, so the restricted token derives from that
/// account's own token and needs no privilege to launch the target. The target
/// inherits this process's desktop.
///
/// # Errors
///
/// Returns the last operating system error when the token, job, or process
/// cannot be created.
pub fn run_restricted_child(program: &str, args: &[String], cwd: &Path) -> io::Result<u32> {
    let token = RestrictedToken::create()?;
    let job = create_job()?;

    let command_line = build_command_line(program, args);
    let mut command: Vec<u16> = command_line
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let directory: Vec<u16> = cwd
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let environment = environment_block(&[], &[], false);

    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = u32::try_from(std::mem::size_of::<STARTUPINFOW>()).unwrap_or(u32::MAX);
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let created = unsafe {
        CreateProcessAsUserW(
            token.handle(),
            ptr::null(),
            command.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            environment.as_ptr().cast(),
            directory.as_ptr(),
            &raw const startup,
            &raw mut info,
        )
    };
    if created == 0 {
        let error = io::Error::last_os_error();
        unsafe { CloseHandle(job) };
        return Err(error);
    }

    let mut exit_code = 0u32;
    unsafe {
        AssignProcessToJobObject(job, info.hProcess);
        ResumeThread(info.hThread);
        WaitForSingleObject(info.hProcess, INFINITE);
        GetExitCodeProcess(info.hProcess, &raw mut exit_code);
        CloseHandle(info.hThread);
        CloseHandle(info.hProcess);
        CloseHandle(job);
    }
    Ok(exit_code)
}

#[allow(clippy::too_many_arguments)]
fn launch(
    program: &str,
    args: &[String],
    cwd: &Path,
    env: &[(String, String)],
    env_remove: &[String],
    clear_env: bool,
    credentials: &SandboxCredentials,
    desktop: &mut PrivateDesktop,
) -> io::Result<(HANDLE, HANDLE)> {
    let command_line = build_command_line(program, args);
    let mut command: Vec<u16> = command_line
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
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

    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = u32::try_from(std::mem::size_of::<STARTUPINFOW>()).unwrap_or(u32::MAX);
    startup.lpDesktop = desktop.startup_desktop();
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let created = unsafe {
        CreateProcessWithLogonW(
            user.as_ptr(),
            ptr::null(),
            password.as_ptr(),
            LOGON_WITH_PROFILE,
            ptr::null(),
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
        unsafe { CloseHandle(job) };
        return Err(error);
    }

    unsafe {
        AssignProcessToJobObject(job, info.hProcess);
        ResumeThread(info.hThread);
        CloseHandle(info.hThread);
    }
    Ok((info.hProcess, job))
}

/// Read and execute rights for the working directory.
const READ_EXECUTE: u32 = 0x0012_00A0 | 0x0012_0089;
/// Traverse and read-attributes rights for the ancestors on the way to it.
const TRAVERSE: u32 = 0x0000_00A0;

/// Let the account reach and use the working directory.
///
/// The account is a different user, so by default it cannot even traverse the
/// caller's profile on the way to the working directory, and
/// `CreateProcessWithLogonW` rejects the launch when it cannot use the current
/// directory.
fn grant_working_directory(cwd: &Path, sid: &Sid) {
    let _ = crate::acl::grant(cwd, sid, READ_EXECUTE);
    for ancestor in cwd.ancestors().skip(1) {
        let _ = crate::acl::grant_exact(ancestor, sid, TRAVERSE);
    }
}

fn create_job() -> io::Result<HANDLE> {
    let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if job.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let length = u32::try_from(std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
        .unwrap_or(u32::MAX);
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
        unsafe { CloseHandle(job) };
        return Err(error);
    }
    Ok(job)
}

fn environment_block(overrides: &[(String, String)], remove: &[String], clear: bool) -> Vec<u16> {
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

fn build_command_line(program: &str, args: &[String]) -> String {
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
    use super::{environment_block, run_as_sandbox};
    use mkbox_core::FilesystemPolicy;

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
    fn the_sandbox_account_can_run_a_process() {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_owned());
        let cwd = std::path::Path::new(&root).join("System32");
        let args = vec!["/C".to_owned(), "exit 7".to_owned()];
        match run_as_sandbox(&FilesystemPolicy::default(), "cmd", &args, &cwd) {
            Ok(code) => assert_eq!(code, 7),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("the sandbox process failed to start: {error}"),
        }
    }
}
