//! The elevated command runner.
//!
//! Windows does not let the real user call `CreateProcessAsUserW` with a
//! restricted token for a different account. Following the two-phase pattern
//! described in the Codex Windows sandbox writeup, `mkbox` first launches this
//! hidden mode as the sandbox account via `CreateProcessWithLogonW`. Running as
//! that account, this module mints a write-restricted token from its own token
//! and launches the real command under it with `CreateProcessAsUserW`.

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::ExitStatusExt;
use std::path::Path;
use std::process::ExitStatus;
use std::ptr;

use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, GetExitCodeProcess, INFINITE,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW, WaitForSingleObject,
};

use crate::{Sid, protect, token::RestrictedToken};

/// Run `program` under a write-restricted token derived from the current token.
///
/// The caller must already be running as the sandbox account. The runner waits
/// for the child and returns its exit status so the parent sees the command's
/// result.
///
/// # Errors
///
/// Returns the last operating system error when the token or child process
/// cannot be created, or when the child's exit code cannot be read.
pub fn run(
    capability: &Sid,
    program: &str,
    args: &[String],
    cwd: &Path,
    chunked_env: bool,
) -> io::Result<ExitStatus> {
    protect::deny_current_user()?;
    protect::deny_for_sandbox(capability)?;
    let token = RestrictedToken::create_elevated(capability)?;
    let resolved = mkbox_core::resolve_command(program, args);
    let (application, mut command) = crate::launch_parts(&resolved);
    let directory: Vec<u16> = cwd
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let environment = if chunked_env {
        let decoded = crate::launch_environment::decode_current();
        crate::environment_block(&decoded, &[], false)
    } else {
        crate::environment_block(&[], &[], false)
    };

    // SAFETY: the standard handle constants are valid.
    let stdin = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    // SAFETY: the standard handle constants are valid.
    let stdout = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    // SAFETY: the standard handle constants are valid.
    let stderr = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
    // SAFETY: the zeroed struct is a valid Win32 startup information structure.
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = u32::try_from(std::mem::size_of::<STARTUPINFOW>()).unwrap_or(u32::MAX);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = stdin;
    startup.hStdOutput = stdout;
    startup.hStdError = stderr;
    // SAFETY: the zeroed struct is a valid Win32 process information structure.
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    // SAFETY: the restricted token, command line, directory, startup info, and process info are valid.
    let created = unsafe {
        CreateProcessAsUserW(
            token.handle(),
            application.as_ref().map_or(ptr::null(), Vec::as_ptr),
            command.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            CREATE_UNICODE_ENVIRONMENT,
            environment.as_ptr().cast(),
            directory.as_ptr(),
            &raw const startup,
            &raw mut info,
        )
    };
    if created == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the thread handle is owned by this runner.
    unsafe { windows_sys::Win32::Foundation::CloseHandle(info.hThread) };
    // SAFETY: the process handle is valid and INFINITE waits for the child to exit.
    unsafe { WaitForSingleObject(info.hProcess, INFINITE) };
    let mut code = 0u32;
    // SAFETY: the process handle is valid and the code out-pointer is writable.
    let ok = unsafe { GetExitCodeProcess(info.hProcess, &raw mut code) };
    // SAFETY: the process handle is owned by this runner.
    unsafe { windows_sys::Win32::Foundation::CloseHandle(info.hProcess) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ExitStatus::from_raw(code))
}
