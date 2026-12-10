//! Run a process as the provisioned sandbox account.

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessWithLogonW, GetExitCodeProcess,
    INFINITE, LOGON_WITH_PROFILE, PROCESS_INFORMATION, ResumeThread, STARTUPINFOW,
    WaitForSingleObject,
};

use crate::credentials::{self, SandboxCredentials};
use crate::desktop::PrivateDesktop;

/// Run `program` as the sandbox account on a private desktop and return its
/// exit code.
///
/// The account and password come from the setup script. The child starts
/// suspended, is assigned to a kill-on-close job object, then resumed and waited
/// on. The job is terminated after the child exits, so anything it started is
/// cleaned up.
///
/// # Errors
///
/// Returns [`io::ErrorKind::NotFound`] when the sandbox account has not been
/// provisioned, and the last operating system error when the desktop, the job,
/// or the process cannot be created.
pub fn run_as_sandbox(program: &str, args: &[String], cwd: &Path) -> io::Result<u32> {
    let credentials = credentials::read()?;
    let mut desktop = PrivateDesktop::create()?;
    launch(program, args, cwd, &credentials, &mut desktop)
}

fn launch(
    program: &str,
    args: &[String],
    cwd: &Path,
    credentials: &SandboxCredentials,
    desktop: &mut PrivateDesktop,
) -> io::Result<u32> {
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
            ptr::null(),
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

    let mut exit_code: u32 = 0;
    unsafe {
        AssignProcessToJobObject(job, info.hProcess);
        ResumeThread(info.hThread);
        WaitForSingleObject(info.hProcess, INFINITE);
        GetExitCodeProcess(info.hProcess, ptr::addr_of_mut!(exit_code));
        TerminateJobObject(job, exit_code);
        CloseHandle(info.hThread);
        CloseHandle(info.hProcess);
        CloseHandle(job);
    }
    Ok(exit_code)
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
    use super::run_as_sandbox;

    #[test]
    fn the_sandbox_account_can_run_a_process() {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_owned());
        let cwd = std::path::Path::new(&root).join("System32");
        let args = vec!["/C".to_owned(), "exit 7".to_owned()];
        match run_as_sandbox("cmd", &args, &cwd) {
            Ok(code) => assert_eq!(code, 7),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("the sandbox process failed to start: {error}"),
        }
    }
}
