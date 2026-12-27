//! Open directories without following reparse points.
//!
//! Windows resolves junctions and symlinks while applying ACLs by pathname, so
//! a policy target can be swapped between resolution and the ACL write. Opening
//! with `OBJ_DONT_REPARSE` fails if any component is a reparse point, and the
//! resulting handle pins the exact directory while its ACL is changed.

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::{Component, Path};
use std::ptr;

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{FILE_DIRECTORY_FILE, FILE_OPEN, NtCreateFile};
use windows_sys::Win32::Foundation::{HANDLE, NTSTATUS, RtlNtStatusToDosError};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetLongPathNameW, QueryDosDeviceW,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

const STATUS_REPARSE_POINT_ENCOUNTERED: NTSTATUS = -1_071_742_598;
const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0080;
const OBJ_DONT_REPARSE: u32 = 0x0000_1000;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// Validate an absolute local-drive directory path without touching the disk.
fn validate_local_directory_path(path: &Path) -> io::Result<()> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid directory path");
    if !path.is_absolute() {
        return Err(invalid());
    }
    let mut components = path.components();
    match components.next() {
        Some(Component::Prefix(prefix))
            if matches!(
                prefix.kind(),
                std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)
            ) => {}
        _ => return Err(invalid()),
    }
    for component in components {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) if !name.to_string_lossy().contains(':') => {}
            _ => return Err(invalid()),
        }
    }
    Ok(())
}

fn nt_path(path: &Path) -> io::Result<Vec<u16>> {
    validate_local_directory_path(path)?;
    let mut source: Vec<u16> = Vec::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => source.extend(prefix.as_os_str().encode_wide()),
            Component::RootDir => source.push(u16::from(b'\\')),
            Component::CurDir => {}
            Component::Normal(name) => {
                source.extend(name.encode_wide());
                source.push(u16::from(b'\\'));
            }
            Component::ParentDir => {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "relative path"));
            }
        }
    }
    if source.last() == Some(&u16::from(b'\\')) {
        source.pop();
    }
    source.push(0);
    let mut long = vec![0u16; source.len() + 1024];
    // SAFETY: both buffers are null-terminated and the output buffer is writable.
    let written = unsafe {
        GetLongPathNameW(
            source.as_ptr(),
            long.as_mut_ptr(),
            u32::try_from(long.len()).unwrap_or(u32::MAX),
        )
    };
    if written == 0 {
        return Err(io::Error::last_os_error());
    }
    let length = long
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(usize::try_from(written).unwrap_or(0));
    long.truncate(length);
    source = long;
    let offset = if matches!(
        path.components().next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), std::path::Prefix::VerbatimDisk(_))
    ) {
        4
    } else {
        0
    };
    let drive = [source[offset], u16::from(b':'), 0];
    let mut volume = vec![0u16; 32_768];
    // SAFETY: the drive name is null-terminated and the volume buffer is writable.
    let length = unsafe {
        QueryDosDeviceW(
            drive.as_ptr(),
            volume.as_mut_ptr(),
            u32::try_from(volume.len()).unwrap_or(u32::MAX),
        )
    };
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    let written = volume
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(usize::try_from(length).unwrap_or(0));
    volume.truncate(written);
    let prefix = br"\Device\HarddiskVolume";
    let ok = volume.len() > prefix.len()
        && volume[..prefix.len()]
            .iter()
            .zip(prefix)
            .all(|(&unit, expected)| {
                u8::try_from(unit).is_ok_and(|unit| unit.eq_ignore_ascii_case(expected))
            })
        && volume[prefix.len()..]
            .iter()
            .all(|unit| u8::try_from(*unit).is_ok_and(|byte| byte.is_ascii_digit()));
    if !ok {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory drive is not a local disk volume",
        ));
    }
    let tail = &source[offset + 2..];
    volume.extend_from_slice(tail);
    volume.push(0);
    Ok(volume)
}

/// Open `path` as a directory, refusing any reparse point in the path.
///
/// # Errors
///
/// Returns an IO error when the path is invalid, missing, or contains a reparse
/// point.
pub fn open_directory_no_reparse(path: &Path, write_dac: bool) -> io::Result<OwnedHandle> {
    let mut name = nt_path(path)?;
    let name_length = u16::try_from((name.len() - 1) * 2)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path is too long"))?;
    let maximum_length = u16::try_from(name.len() * 2)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path is too long"))?;
    let unicode = windows_sys::Win32::Foundation::UNICODE_STRING {
        Length: name_length,
        MaximumLength: maximum_length,
        Buffer: name.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(std::mem::size_of::<OBJECT_ATTRIBUTES>()).unwrap_or(u32::MAX),
        RootDirectory: ptr::null_mut(),
        ObjectName: std::ptr::from_ref(&unicode).cast_mut(),
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: ptr::null(),
        SecurityQualityOfService: ptr::null(),
    };
    let mut status_block = IO_STATUS_BLOCK {
        Anonymous: windows_sys::Win32::System::IO::IO_STATUS_BLOCK_0 { Status: 0 },
        Information: 0,
    };
    let mut handle: HANDLE = ptr::null_mut();
    // SAFETY: the object attributes, status block, and handle out-pointer are valid.
    let status = unsafe {
        NtCreateFile(
            std::ptr::from_mut(&mut handle),
            if write_dac { 0x0006_00A0 } else { 0x0000_00A0 },
            std::ptr::from_ref(&attributes),
            std::ptr::from_mut(&mut status_block),
            ptr::null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            FILE_DIRECTORY_FILE,
            ptr::null(),
            0,
        )
    };
    if status < 0 {
        if status == STATUS_REPARSE_POINT_ENCOUNTERED {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path contains a reparse point",
            ));
        }
        // SAFETY: RtlNtStatusToDosError accepts any NTSTATUS value.
        let code = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(code.cast_signed()));
    }
    if handle.is_null() || handle == -1isize as HANDLE {
        return Err(io::Error::other("NtCreateFile returned an invalid handle"));
    }
    // SAFETY: NtCreateFile produced a valid owned handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Open a file without following a final reparse point.
///
/// # Errors
///
/// Returns an IO error when the path is invalid, missing, or is a reparse point.
pub fn open_file_no_reparse(path: &Path) -> io::Result<OwnedHandle> {
    validate_local_directory_path(path)?;
    let mut wide: Vec<u16> = Vec::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => wide.extend(prefix.as_os_str().encode_wide()),
            Component::RootDir => wide.push(u16::from(b'\\')),
            Component::CurDir => {}
            Component::Normal(name) => {
                wide.extend(name.encode_wide());
                wide.push(u16::from(b'\\'));
            }
            Component::ParentDir => {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "relative path"));
            }
        }
    }
    if wide.last() == Some(&u16::from(b'\\')) {
        wide.pop();
    }
    wide.push(0);
    let mut long = vec![0u16; wide.len() + 1024];
    // SAFETY: both buffers are null-terminated and the output buffer is writable.
    let written = unsafe {
        GetLongPathNameW(
            wide.as_ptr(),
            long.as_mut_ptr(),
            u32::try_from(long.len()).unwrap_or(u32::MAX),
        )
    };
    if written == 0 {
        return Err(io::Error::last_os_error());
    }
    let length = long
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(usize::try_from(written).unwrap_or(0));
    long.truncate(length);
    long.push(0);
    // SAFETY: the path is null-terminated; OPEN_REPARSE_POINT prevents following
    // a final symlink and the reparse attribute is checked on the returned handle.
    let handle = unsafe {
        windows_sys::Win32::Storage::FileSystem::CreateFileW(
            long.as_ptr(),
            0x0006_00A0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            windows_sys::Win32::Storage::FileSystem::OPEN_EXISTING,
            windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT
                | windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if handle == -1isize as HANDLE {
        return Err(io::Error::last_os_error());
    }
    let mut attributes = windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_TAG_INFO {
        FileAttributes: 0,
        ReparseTag: 0,
    };
    // SAFETY: the handle is valid and the info struct is writable.
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetFileInformationByHandleEx(
            handle,
            windows_sys::Win32::Storage::FileSystem::FileAttributeTagInfo,
            std::ptr::from_mut(&mut attributes).cast(),
            u32::try_from(std::mem::size_of_val(&attributes)).unwrap_or(u32::MAX),
        )
    };
    if ok == 0 {
        // SAFETY: the handle was returned by CreateFileW and is owned here.
        unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
        return Err(io::Error::last_os_error());
    }
    if attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        // SAFETY: the handle was returned by CreateFileW and is owned here.
        unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains a reparse point",
        ));
    }
    // SAFETY: CreateFileW returned a valid owned handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

#[cfg(test)]
mod tests {
    use std::os::windows::io::AsRawHandle;

    use super::open_directory_no_reparse;

    #[test]
    fn rejects_relative_paths() {
        assert!(open_directory_no_reparse(std::path::Path::new("relative"), false).is_err());
    }

    #[test]
    fn opens_an_existing_directory() {
        let handle = open_directory_no_reparse(std::path::Path::new("C:\\Windows"), false)
            .expect("open Windows directory");
        assert!(!handle.as_raw_handle().is_null());
    }
}
