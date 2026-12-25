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
use windows_sys::Win32::Security::{ACL, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread};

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
