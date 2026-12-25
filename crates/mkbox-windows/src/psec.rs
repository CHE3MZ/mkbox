//! Build a Process Security Environment (PSEC) sandbox policy.
//!
//! PSEC is the sandbox description the `CreateProcessSecurityEnvironment` API
//! consumes. The description is a `FlatBuffers` `ProcessSecurityEnvironment`
//! table with the file identifier `PSEC`. This module turns a resolved policy
//! into that buffer. Calling the API itself is gated on a host feature this
//! build does not assume, so [`spawn`] reports it as unsupported.

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::sync::OnceLock;

use flatbuffers::{FlatBufferBuilder, VOffsetT, WIPOffset};
use mkbox_core::{PathEntry, SandboxPolicy};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HMODULE};
use windows_sys::Win32::System::Console::{GetStdHandle, STD_INPUT_HANDLE};
use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
    InitializeProcThreadAttributeList, PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES,
    STARTUPINFOEXW, STARTUPINFOW, UpdateProcThreadAttribute,
};

use crate::spawn::SandboxProcess;

/// The `FlatBuffers` file identifier on a PSEC buffer.
const FILE_IDENTIFIER: &str = "PSEC";
/// The schema version written into every buffer.
const SCHEMA_MAJOR: u32 = 1;
const SCHEMA_MINOR: u32 = 1;

/// The vtable byte offset of a table field.
const fn slot(index: VOffsetT) -> VOffsetT {
    4 + index * 2
}

/// Build the PSEC buffer for `policy`, pointing the proxy at `proxy_url`.
///
/// Writes and reads map to the schema's `fs_read_write` and `fs_read_only`
/// lists, and denied reads map to `fs_deny`. The network block denies egress by
/// default and names the proxy when one is running.
#[must_use]
pub fn build(policy: &SandboxPolicy, proxy_url: Option<&str>) -> Vec<u8> {
    let mut builder = FlatBufferBuilder::new();

    let read_write = {
        let values = paths(&policy.filesystem.allow_write);
        if values.is_empty() {
            None
        } else {
            let offsets: Vec<WIPOffset<&str>> = values
                .iter()
                .map(|value| builder.create_string(value))
                .collect();
            Some(builder.create_vector(&offsets))
        }
    };
    let read_only = {
        let values = paths(&policy.filesystem.allow_read);
        if values.is_empty() {
            None
        } else {
            let offsets: Vec<WIPOffset<&str>> = values
                .iter()
                .map(|value| builder.create_string(value))
                .collect();
            Some(builder.create_vector(&offsets))
        }
    };
    let deny = {
        let values = paths(&policy.filesystem.deny_read);
        if values.is_empty() {
            None
        } else {
            let offsets: Vec<WIPOffset<&str>> = values
                .iter()
                .map(|value| builder.create_string(value))
                .collect();
            Some(builder.create_vector(&offsets))
        }
    };

    let proxy = proxy_url.map(|url| {
        let url = builder.create_string(url);
        let table = builder.start_table();
        builder.push_slot_always::<WIPOffset<&str>>(slot(0), url);
        builder.end_table(table)
    });
    let egress = empty_table(&mut builder);
    let ingress = empty_table(&mut builder);
    let network = {
        let table = builder.start_table();
        if let Some(proxy) = proxy {
            builder.push_slot_always(slot(0), proxy);
        }
        builder.push_slot_always(slot(1), egress);
        builder.push_slot_always(slot(3), ingress);
        builder.end_table(table)
    };

    let capabilities = builder.create_string("mkbox");
    let version = SCHEMA_MAJOR | (SCHEMA_MINOR << 16);
    let root = {
        let table = builder.start_table();
        builder.push_slot_always::<u32>(slot(0), version);
        builder.push_slot_always::<WIPOffset<&str>>(slot(1), capabilities);
        if let Some(vector) = read_write {
            builder.push_slot_always(slot(4), vector);
        }
        if let Some(vector) = read_only {
            builder.push_slot_always(slot(5), vector);
        }
        if let Some(vector) = deny {
            builder.push_slot_always(slot(6), vector);
        }
        builder.push_slot_always(slot(7), network);
        builder.end_table(table)
    };
    builder.finish(root, Some(FILE_IDENTIFIER));
    builder.finished_data().to_vec()
}

fn empty_table(builder: &mut FlatBufferBuilder) -> WIPOffset<flatbuffers::TableFinishedWIPOffset> {
    let table = builder.start_table();
    builder.end_table(table)
}

fn paths(entries: &[PathEntry]) -> Vec<String> {
    entries
        .iter()
        .filter_map(|entry| match entry {
            PathEntry::Literal(path) => Some(path.to_string_lossy().into_owned()),
            PathEntry::Glob(pattern) => Some(pattern.clone()),
            PathEntry::All => None,
        })
        .collect()
}

/// The `ProcThreadAttributeSecurityEnvironment` value (`0x23` with the input flag).
const ATTRIBUTE_SECURITY_ENVIRONMENT: usize = 0x23 | 0x0002_0000;

type CreateFn = unsafe extern "system" fn(*const c_void, u32, u32, *mut HANDLE) -> i32;
type QueryFn = unsafe extern "system" fn(*mut u64) -> i32;
type CloseFn = unsafe extern "system" fn(HANDLE);

struct Api {
    create: CreateFn,
    query: QueryFn,
    close: CloseFn,
}

/// Whether the host exposes the process security environment exports.
#[must_use]
pub fn available() -> bool {
    api().is_some()
}

/// The feature flags the host advertises, when it exposes the API.
#[must_use]
pub fn support_flags() -> Option<u64> {
    let api = api()?;
    let mut flags = 0u64;
    // SAFETY: query matches the documented ABI and flags is a valid out-pointer.
    let status = unsafe { (api.query)(&raw mut flags) };
    (status >= 0).then_some(flags)
}

fn api() -> Option<&'static Api> {
    static CACHE: OnceLock<Option<Api>> = OnceLock::new();
    CACHE.get_or_init(load).as_ref()
}

fn load() -> Option<Api> {
    let name: Vec<u16> = "processmodel.dll"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: name is a valid wide string; the System32-only search keeps the
    // load to the system copy, and the module stays resident.
    let module =
        unsafe { LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() {
        return None;
    }
    let create = resolve(module, b"CreateProcessSecurityEnvironment\0")?;
    let query = resolve(module, b"QueryProcessSecurityEnvironmentSupport\0")?;
    let close = resolve(module, b"CloseProcessSecurityEnvironment\0")?;
    // SAFETY: each pointer resolved from the named export and transmuted to the
    // signature the header declares.
    Some(Api {
        // SAFETY: the export address matches the declared function signature.
        create: unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, CreateFn>(create)
        },
        // SAFETY: the export address matches the declared function signature.
        query: unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, QueryFn>(query)
        },
        // SAFETY: the export address matches the declared function signature.
        close: unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, CloseFn>(close)
        },
    })
}

fn resolve(module: HMODULE, name: &[u8]) -> Option<unsafe extern "system" fn() -> isize> {
    // SAFETY: module is a loaded DLL and name is a null-terminated export name.
    unsafe { GetProcAddress(module, name.as_ptr()) }
}

/// An open process security environment, closed on drop.
pub struct Environment {
    handle: HANDLE,
    close: CloseFn,
}

impl std::fmt::Debug for Environment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Environment")
            .field("handle", &self.handle)
            .finish_non_exhaustive()
    }
}

impl Drop for Environment {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: close was resolved from the module that produced handle.
            unsafe { (self.close)(self.handle) };
        }
    }
}

/// Create a process security environment from a PSEC buffer.
///
/// # Errors
///
/// Returns [`io::ErrorKind::Unsupported`] when the host lacks the API, and the
/// failing HRESULT otherwise.
pub fn create(spec: &[u8]) -> io::Result<Environment> {
    let api = api().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "the process security environment api is unavailable on this host",
        )
    })?;
    let mut handle: HANDLE = ptr::null_mut();
    let size = u32::try_from(spec.len()).unwrap_or(u32::MAX);
    // SAFETY: spec is a valid byte buffer and handle is a valid out-pointer.
    let status = unsafe { (api.create)(spec.as_ptr().cast(), size, 0, &raw mut handle) };
    if status < 0 || handle.is_null() {
        return Err(io::Error::other(format!(
            "CreateProcessSecurityEnvironment failed: 0x{:08x}",
            status.cast_unsigned()
        )));
    }
    Ok(Environment {
        handle,
        close: api.close,
    })
}

/// Run `program` inside a process security environment built from `spec`.
///
/// # Errors
///
/// Returns the IO error when the environment cannot be created or the process
/// cannot be started, and [`io::ErrorKind::Unsupported`] when the host lacks the
/// API.
pub fn spawn(
    spec: &[u8],
    program: &str,
    args: &[String],
    env: &[(String, String)],
    env_remove: &[String],
    clear_env: bool,
    cwd: &Path,
) -> io::Result<SandboxProcess> {
    let environment = create(spec)?;
    let job = crate::spawn::create_job()?;
    let (output, write) = crate::spawn::create_output_pipe()?;

    let (application, mut command) =
        crate::spawn::launch_parts(&mkbox_core::resolve_command(program, args));
    let directory: Vec<u16> = cwd
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let block = crate::spawn::environment_block(env, env_remove, clear_env);

    let mut size = 0usize;
    // SAFETY: the sizing call uses a null list and writes only the byte count.
    unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &raw mut size) };
    if size == 0 {
        // SAFETY: the pipe write handle was returned by create_output_pipe and is owned here.
        unsafe { CloseHandle(write) };
        return Err(io::Error::last_os_error());
    }
    let words = size.div_ceil(std::mem::size_of::<usize>());
    let mut storage = vec![0usize; words];
    let list = storage.as_mut_ptr().cast::<c_void>();
    // SAFETY: storage is pointer-aligned and at least `size` bytes long.
    let initialized = unsafe { InitializeProcThreadAttributeList(list, 1, 0, &raw mut size) };
    if initialized == 0 {
        let error = io::Error::last_os_error();
        // SAFETY: the handle was returned by a Win32 API and is owned by this code.
        unsafe { CloseHandle(write) };
        return Err(error);
    }
    // SAFETY: the list is initialized and the environment handle outlives the call.
    let updated = unsafe {
        UpdateProcThreadAttribute(
            list,
            0,
            ATTRIBUTE_SECURITY_ENVIRONMENT,
            (&raw const environment.handle).cast(),
            std::mem::size_of::<HANDLE>(),
            ptr::null_mut(),
            ptr::null(),
        )
    };
    if updated == 0 {
        let error = io::Error::last_os_error();
        // SAFETY: the handle was returned by a Win32 API and is owned by this code.
        unsafe {
            DeleteProcThreadAttributeList(list);
            CloseHandle(write);
        }
        return Err(error);
    }

    // SAFETY: the standard handle constant is valid and the returned handle is used as-is.
    let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    startup.StartupInfo.cb =
        u32::try_from(std::mem::size_of::<STARTUPINFOEXW>()).unwrap_or(u32::MAX);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    // SAFETY: application, command line, directory, startup info, and process info pointers are valid and null-terminated.
    startup.StartupInfo.hStdInput = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    startup.StartupInfo.hStdOutput = write;
    startup.StartupInfo.hStdError = write;
    startup.lpAttributeList = list;
    // SAFETY: application, command line, directory, startup info, and process info pointers are valid and null-terminated.
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    // SAFETY: application, command line, directory, startup info, and process info pointers are valid and null-terminated.
    let created = unsafe {
        CreateProcessW(
            application.as_ref().map_or(ptr::null(), Vec::as_ptr),
            command.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            block.as_ptr().cast(),
            directory.as_ptr(),
            (&raw const startup).cast::<STARTUPINFOW>(),
            &raw mut info,
        )
    };
    // SAFETY: the handle was returned by a Win32 API and is owned by this code.
    unsafe {
        DeleteProcThreadAttributeList(list);
        CloseHandle(write);
    }
    if created == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the handle was returned by a Win32 API and is owned by this code.
    unsafe {
        AssignProcessToJobObject(job, info.hProcess);
        ResumeThread(info.hThread);
        CloseHandle(info.hThread);
    }
    Ok(SandboxProcess::new(
        info.hProcess,
        job,
        Some(output),
        None,
        Some(environment),
    ))
}

#[cfg(test)]
mod tests {
    use super::{build, paths};
    use mkbox_core::{FilesystemPolicy, PathEntry, SandboxPolicy};

    #[test]
    fn paths_keep_literals_and_globs_and_skip_the_root() {
        let entries = [
            PathEntry::literal("C:\\work"),
            PathEntry::glob("**/.env"),
            PathEntry::all(),
        ];
        assert_eq!(paths(&entries), vec!["C:\\work", "**/.env"]);
    }

    #[test]
    fn a_buffer_carries_the_psec_identifier() {
        let buffer = build(&SandboxPolicy::default(), None);
        assert_eq!(&buffer[4..8], b"PSEC");
    }

    #[test]
    fn creating_without_the_api_reports_unsupported() {
        if !super::available() {
            let error = super::create(&[]).expect_err("the api is unavailable");
            assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
        }
    }

    #[test]
    fn the_version_reads_back_from_the_root_table() {
        let buffer = build(&SandboxPolicy::default(), None);
        assert_eq!(root_version(&buffer), 0x0001_0001);
    }

    #[test]
    fn a_policy_with_paths_builds() {
        let policy = SandboxPolicy {
            filesystem: FilesystemPolicy {
                deny_read: vec![PathEntry::literal("C:\\secret")],
                allow_write: vec![PathEntry::literal("C:\\work")],
                ..FilesystemPolicy::default()
            },
            ..SandboxPolicy::default()
        };
        let buffer = build(&policy, Some("http://127.0.0.1:60080"));
        assert_eq!(&buffer[4..8], b"PSEC");
    }

    fn root_version(buffer: &[u8]) -> u32 {
        let root = u32::from_le_bytes(buffer[0..4].try_into().unwrap()) as usize;
        let soffset = i32::from_le_bytes(buffer[root..root + 4].try_into().unwrap());
        let vtable = root.wrapping_sub_signed(soffset as isize);
        let entry = u16::from_le_bytes(buffer[vtable + 4..vtable + 6].try_into().unwrap()) as usize;
        u32::from_le_bytes(buffer[root + entry..root + entry + 4].try_into().unwrap())
    }
}
