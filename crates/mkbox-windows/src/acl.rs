//! Read and edit filesystem access rules for the sandbox account.

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, HLOCAL, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSidToSidW, DENY_ACCESS, EXPLICIT_ACCESS_W, GRANT_ACCESS,
    GetNamedSecurityInfoW, GetSecurityInfo, REVOKE_ACCESS, SE_FILE_OBJECT, SetEntriesInAclW,
    SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, CONTAINER_INHERIT_ACE, CopySid, DACL_SECURITY_INFORMATION, EqualSid,
    GetAce, GetLengthSid, GetSecurityDescriptorDacl, GetTokenInformation, GetUserObjectSecurity,
    InitializeSecurityDescriptor, LookupAccountNameW, OBJECT_INHERIT_ACE, PSECURITY_DESCRIPTOR,
    PSID, SECURITY_DESCRIPTOR, SetSecurityDescriptorDacl, SetUserObjectSecurity, TOKEN_QUERY,
    TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// An owned security identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sid(Vec<u8>);

impl Sid {
    /// Build a SID from its binary form.
    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Resolve a local account name to its SID.
    ///
    /// # Errors
    ///
    /// Returns the operating system error when the account does not exist.
    pub fn from_account(name: &str) -> io::Result<Self> {
        let name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut size = 0u32;
        let mut domain_size = 0u32;
        let mut use_kind = 0;
        // SAFETY: the buffers and length pointers are valid for the queried account.
        unsafe {
            LookupAccountNameW(
                ptr::null(),
                name.as_ptr(),
                ptr::null_mut(),
                &raw mut size,
                ptr::null_mut(),
                &raw mut domain_size,
                &raw mut use_kind,
            );
        }
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = vec![0u8; size as usize];
        let mut domain = vec![0u16; domain_size as usize];
        // SAFETY: the buffers and length pointers are valid for the queried account.
        let ok = unsafe {
            LookupAccountNameW(
                ptr::null(),
                name.as_ptr(),
                buffer.as_mut_ptr().cast(),
                &raw mut size,
                domain.as_mut_ptr(),
                &raw mut domain_size,
                &raw mut use_kind,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        buffer.truncate(size as usize);
        Ok(Self(buffer))
    }

    /// Build a SID from its string form, like `S-1-5-21-1-2-3-4`.
    ///
    /// # Errors
    ///
    /// Returns the operating system error when the text is not a valid SID.
    pub fn from_string(text: &str) -> io::Result<Self> {
        let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let mut source: PSID = ptr::null_mut();
        // SAFETY: both SID buffers are valid and the destination has the reported length.
        if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &raw mut source) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: both SID buffers are valid and the destination has the reported length.
        let length = unsafe { GetLengthSid(source) } as usize;
        let mut bytes = vec![0u8; length];
        // SAFETY: both SID buffers are valid and the destination has the reported length.
        let copied = unsafe {
            CopySid(
                u32::try_from(length).unwrap_or(u32::MAX),
                bytes.as_mut_ptr().cast(),
                source,
            )
        };
        // SAFETY: the pointer came from a Win32 LocalAlloc family function.
        unsafe { LocalFree(source as HLOCAL) };
        if copied == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(bytes))
    }

    /// The SID of the current process user.
    ///
    /// # Errors
    ///
    /// Returns the operating system error when the token cannot be read.
    pub fn current_user() -> io::Result<Self> {
        // SAFETY: process handle is valid and the out-pointer receives a token handle.
        unsafe {
            let mut token: HANDLE = ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut size = 0u32;
            GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &raw mut size);
            let words = (size as usize).div_ceil(8).max(1);
            let mut buffer = vec![0u64; words];
            let ok = GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                size,
                &raw mut size,
            );
            let error = io::Error::last_os_error();
            CloseHandle(token);
            if ok == 0 {
                return Err(error);
            }
            let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
            let length = GetLengthSid(user.User.Sid) as usize;
            let mut bytes = vec![0u8; length];
            if CopySid(
                u32::try_from(length).unwrap_or(u32::MAX),
                bytes.as_mut_ptr().cast(),
                user.User.Sid,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(bytes))
        }
    }

    pub(crate) fn as_ptr(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast()
    }

    /// The SID in string form, like `S-1-5-21-`.
    ///
    /// # Errors
    ///
    /// Returns the last operating system error when the SID cannot be written.
    pub fn to_string(&self) -> io::Result<String> {
        let mut text: *mut u16 = ptr::null_mut();
        // SAFETY: the SID is valid and the returned string is freed with LocalFree.
        if unsafe { ConvertSidToStringSidW(self.as_ptr(), &raw mut text) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut length = 0;
        // SAFETY: the pointer came from a Win32 LocalAlloc family function.
        while unsafe { *text.add(length) } != 0 {
            length += 1;
        }
        // SAFETY: the pointer came from a Win32 LocalAlloc family function.
        let value = unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(text, length)) };
        // SAFETY: the pointer came from a Win32 LocalAlloc family function.
        unsafe { LocalFree(text as HLOCAL) };
        Ok(value)
    }
}

/// Grant `sid` access to a kernel user object (a window station or desktop)
/// through its handle.
///
/// # Errors
///
/// Returns the operating system error when the object's access list cannot be
/// read or written.
pub fn grant_user_object(object: HANDLE, sid: &Sid, rights: u32) -> io::Result<()> {
    let information = DACL_SECURITY_INFORMATION;
    let mut needed = 0u32;
    // SAFETY: the handle and security information mask are valid.
    unsafe {
        GetUserObjectSecurity(
            object,
            &raw const information,
            ptr::null_mut(),
            0,
            &raw mut needed,
        );
    }
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = vec![0u8; needed as usize];
    // SAFETY: the handle and security information mask are valid.
    let read = unsafe {
        GetUserObjectSecurity(
            object,
            &raw const information,
            buffer.as_mut_ptr().cast(),
            needed,
            &raw mut needed,
        )
    };
    if read == 0 {
        return Err(io::Error::last_os_error());
    }

    let descriptor: PSECURITY_DESCRIPTOR = buffer.as_mut_ptr().cast();
    let mut present = 0i32;
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut defaulted = 0i32;
    // SAFETY: the descriptor pointer is valid and the ACL out-pointer is writable.
    if unsafe {
        GetSecurityDescriptorDacl(
            descriptor,
            &raw mut present,
            &raw mut dacl,
            &raw mut defaulted,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let old = if present == 0 { ptr::null_mut() } else { dacl };
    // SAFETY: the Win32 API receives valid handles, buffers, and null-terminated strings.
    if unsafe { acl_has_sid(old, sid) } {
        return Ok(());
    }

    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: rights,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: 0,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid.as_ptr().cast::<u16>(),
        },
    };
    let mut updated: *mut ACL = ptr::null_mut();
    // SAFETY: the explicit access array is valid; the returned ACL is freed by the caller.
    let status = unsafe { SetEntriesInAclW(1, &raw const entry, old, &raw mut updated) };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }
    // SAFETY: the descriptor and ACL pointers are valid.
    let mut absolute: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
    // SAFETY: the descriptor and ACL pointers are valid.
    let initialized = unsafe { InitializeSecurityDescriptor((&raw mut absolute).cast(), 1) };
    // SAFETY: the descriptor and ACL pointers are valid.
    let stored = unsafe { SetSecurityDescriptorDacl((&raw mut absolute).cast(), 1, updated, 0) };
    // SAFETY: the pointer came from a Win32 LocalAlloc family function.
    let applied = unsafe {
        SetUserObjectSecurity(object, &raw const information, (&raw mut absolute).cast())
    };
    // SAFETY: the pointer came from a Win32 LocalAlloc family function.
    unsafe { LocalFree(updated as HLOCAL) };
    if initialized == 0 || stored == 0 || applied == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Grant `sid` inheriting access on `path`.
///
/// # Errors
///
/// Returns the operating system error when the access list cannot be read or
/// written.
pub fn grant(path: &Path, sid: &Sid, rights: u32) -> io::Result<()> {
    set_entry(
        path,
        sid,
        GRANT_ACCESS,
        rights,
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
    )
}

/// Deny `sid` inheriting access on `path`.
///
/// # Errors
///
/// Returns the operating system error when the access list cannot be read or
/// written.
pub fn deny(path: &Path, sid: &Sid, rights: u32) -> io::Result<()> {
    set_entry(
        path,
        sid,
        DENY_ACCESS,
        rights,
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
    )
}

/// Remove every access entry for `sid` on `path`.
///
/// # Errors
///
/// Returns the operating system error when the access list cannot be read or
/// written.
pub fn remove(path: &Path, sid: &Sid) -> io::Result<()> {
    set_entry(path, sid, REVOKE_ACCESS, 0, 0)
}

/// Remove every access entry for `sid` on `path`.
///
/// # Errors
///
/// Returns the operating system error when the access list cannot be read or
/// written.
pub fn revoke(path: &Path, sid: &Sid) -> io::Result<()> {
    set_entry(path, sid, REVOKE_ACCESS, 0, 0)
}

/// Whether `path` already has an access entry for `sid`.
///
/// # Errors
///
/// Returns the operating system error when the access list cannot be read.
pub fn contains(path: &Path, sid: &Sid) -> io::Result<bool> {
    let wide = wide_path(path);
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: the path is null-terminated and the out-pointers are valid.
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut dacl,
            ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }
    // SAFETY: the pointer came from a Win32 LocalAlloc family function.
    let found = unsafe { acl_has_sid(dacl, sid) };
    // SAFETY: the pointer came from a Win32 LocalAlloc family function.
    unsafe { LocalFree(descriptor as HLOCAL) };
    Ok(found)
}

fn set_entry(path: &Path, sid: &Sid, mode: i32, rights: u32, inheritance: u32) -> io::Result<()> {
    let handle = match crate::no_reparse::open_directory_no_reparse(path, true) {
        Ok(handle) => handle,
        Err(error) if error.kind() == io::ErrorKind::NotADirectory => {
            crate::no_reparse::open_file_no_reparse(path)?
        }
        Err(error) => {
            return Err(io::Error::new(
                error.kind(),
                format!("{}: {error}", path.display()),
            ));
        }
    };
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: the pinned handle and out-pointers are valid.
    let status = unsafe {
        GetSecurityInfo(
            handle.as_raw_handle() as HANDLE,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut dacl,
            ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }

    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: rights,
        grfAccessMode: mode,
        grfInheritance: inheritance,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid.as_ptr().cast::<u16>(),
        },
    };
    let mut updated: *mut ACL = ptr::null_mut();
    // SAFETY: the explicit access array is valid; the returned ACL is freed by the caller.
    let status = unsafe { SetEntriesInAclW(1, &raw const entry, dacl, &raw mut updated) };
    // SAFETY: the descriptor came from a Win32 LocalAlloc family function.
    unsafe { LocalFree(descriptor as HLOCAL) };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }

    // SAFETY: the pinned handle and ACL are valid.
    let status = unsafe {
        SetSecurityInfo(
            handle.as_raw_handle() as HANDLE,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            updated,
            ptr::null_mut(),
        )
    };
    // SAFETY: the ACL came from a Win32 LocalAlloc family function.
    unsafe { LocalFree(updated as HLOCAL) };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }
    Ok(())
}

unsafe fn acl_has_sid(dacl: *const ACL, sid: &Sid) -> bool {
    if dacl.is_null() {
        return false;
    }
    let mut index = 0u32;
    loop {
        let mut ace: *mut c_void = ptr::null_mut();
        // SAFETY: the ACL pointer and index were produced by GetAclInformation.
        if unsafe { GetAce(dacl, index, &raw mut ace) } == 0 {
            return false;
        }
        // SAFETY: both SID pointers are valid.
        let matches = unsafe {
            let header = ace.cast::<ACCESS_ALLOWED_ACE>();
            let kind = (*header).Header.AceType;
            if kind == 0 || kind == 1 {
                let ace_sid: PSID = (&raw const (*header).SidStart).cast::<c_void>().cast_mut();
                EqualSid(ace_sid, sid.as_ptr()) != 0
            } else {
                false
            }
        };
        if matches {
            return true;
        }
        index += 1;
    }
}

fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Sid, contains, grant, remove};
    use windows_sys::Win32::Foundation::GENERIC_ALL;

    #[test]
    fn the_current_user_sid_stringifies() {
        let sid = Sid::current_user().expect("current user SID");
        assert!(sid.to_string().expect("string").starts_with("S-1-5-"));
    }

    #[test]
    fn an_access_entry_can_be_added_and_removed() {
        let sid = random_sid();
        let directory = tempdir();
        assert!(!contains(&directory, &sid).expect("read"));
        grant(&directory, &sid, GENERIC_ALL).expect("grant");
        assert!(contains(&directory, &sid).expect("read"));
        remove(&directory, &sid).expect("remove");
        assert!(!contains(&directory, &sid).expect("read"));
        let _ = std::fs::remove_dir_all(&directory);
    }

    fn random_sid() -> Sid {
        let sub = std::process::id().wrapping_mul(2_654_435_761);
        let mut bytes = vec![1u8, 1u8, 0, 0, 0, 0, 0, 5];
        bytes.extend_from_slice(&sub.to_le_bytes());
        Sid(bytes)
    }

    fn tempdir() -> std::path::PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let path = std::env::temp_dir().join(format!("mkbox-acl-{stamp}"));
        let _ = std::fs::create_dir_all(&path);
        path
    }
}
