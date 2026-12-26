//! Stop a sandboxed child from opening this process and taking its token.
//!
//! The account-free sandbox runs under a restricted token that still shares the
//! caller's user SID, so the child could open this process and duplicate the
//! caller's full token to escape. The capability SID sits in the child's
//! restricting groups, so denying it on the process and thread objects blocks
//! that open. The caller's own token lacks the capability SID, so the deny does
//! not affect it.

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE, HLOCAL, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    DENY_ACCESS, EXPLICIT_ACCESS_W, GetSecurityInfo, SE_KERNEL_OBJECT, SetEntriesInAclW,
    SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken,
};

use crate::acl::Sid;

/// Every right a process or thread object can grant.
const ALL_RIGHTS: u32 = 0x001F_FFFF;

/// Deny `sid` on this process and its threads.
///
/// # Errors
///
/// Returns the operating system error when the access lists cannot be read or
/// written.
pub fn deny_for_sandbox(sid: &Sid) -> io::Result<()> {
    // SAFETY: returns a pseudo-handle that needs no closing.
    unsafe {
        set_deny(GetCurrentProcess(), sid)?;
        set_deny(GetCurrentThread(), sid)?;
    }
    Ok(())
}

/// Deny the current token's user SID on this process and thread.
///
/// The elevated runner still holds a full sandbox-account token until it exits.
/// Denying that account on the runner's kernel objects stops its child from
/// opening the runner and duplicating the unrestricted token.
///
/// # Errors
///
/// Returns the operating system error when the token or access lists cannot be
/// read or written.
pub fn deny_current_user() -> io::Result<()> {
    // SAFETY: OpenProcessToken receives a valid pseudo-handle and out-pointer.
    unsafe {
        let mut token: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut size = 0u32;
        // SAFETY: the token handle is valid and the size out-pointer is writable.
        let queried = windows_sys::Win32::Security::GetTokenInformation(
            token,
            TokenUser,
            ptr::null_mut(),
            0,
            &raw mut size,
        );
        if queried == 0 && io::Error::last_os_error().raw_os_error() != Some(122) {
            let error = io::Error::last_os_error();
            // SAFETY: the handle was returned by OpenProcessToken.
            windows_sys::Win32::Foundation::CloseHandle(token);
            return Err(error);
        }
        let words = usize::try_from(size)
            .unwrap_or(0)
            .div_ceil(std::mem::size_of::<usize>());
        let mut storage = vec![0usize; words];
        // SAFETY: the buffer and size are valid for TokenUser.
        let ok = windows_sys::Win32::Security::GetTokenInformation(
            token,
            TokenUser,
            storage.as_mut_ptr().cast(),
            size,
            &raw mut size,
        );
        // SAFETY: the handle was returned by OpenProcessToken.
        windows_sys::Win32::Foundation::CloseHandle(token);
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: GetTokenInformation wrote a TOKEN_USER into the aligned storage.
        let user = &*storage.as_ptr().cast::<TOKEN_USER>();
        // SAFETY: GetLengthSid returns the length of the SID returned in TOKEN_USER.
        let sid = Sid::from_bytes(
            std::slice::from_raw_parts(
                user.User.Sid.cast::<u8>(),
                windows_sys::Win32::Security::GetLengthSid(user.User.Sid.cast()) as usize,
            )
            .to_vec(),
        );
        set_deny(GetCurrentProcess(), &sid)?;
        set_deny(GetCurrentThread(), &sid)?;
    }
    Ok(())
}

unsafe fn set_deny(object: HANDLE, sid: &Sid) -> io::Result<()> {
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: the object and security information mask are valid; the returned descriptor is freed.
    let status = unsafe {
        GetSecurityInfo(
            object,
            SE_KERNEL_OBJECT,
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
        grfAccessPermissions: ALL_RIGHTS,
        grfAccessMode: DENY_ACCESS,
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
    // SAFETY: the object handle and updated ACL are valid; the ACL is freed afterwards.
    let status = unsafe { SetEntriesInAclW(1, &raw const entry, dacl, &raw mut updated) };
    // SAFETY: the object handle and updated ACL are valid; the ACL is freed afterwards.
    unsafe { LocalFree(descriptor as HLOCAL) };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }

    // SAFETY: the object handle and updated ACL are valid; the ACL is freed afterwards.
    let status = unsafe {
        SetSecurityInfo(
            object,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            updated,
            ptr::null_mut(),
        )
    };
    // SAFETY: the pointer came from a Win32 LocalAlloc family function.
    unsafe { LocalFree(updated as HLOCAL) };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::deny_for_sandbox;
    use crate::acl::Sid;

    #[test]
    fn the_current_process_can_be_locked_down() {
        let sid = Sid::from_string("S-1-5-21-9-8-7-6").expect("sid");
        deny_for_sandbox(&sid).expect("deny on the current process and thread");
    }
}
