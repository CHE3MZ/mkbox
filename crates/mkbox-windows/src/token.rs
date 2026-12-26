//! Create a write-restricted token for the account-free sandbox.

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LUID, SetLastError};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, CreateRestrictedToken, CreateWellKnownSid, DISABLE_MAX_PRIVILEGE,
    DuplicateTokenEx, GetTokenInformation, IsTokenRestricted, LUA_TOKEN, LUID_AND_ATTRIBUTES,
    LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, SID_AND_ATTRIBUTES, SecurityImpersonation,
    TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_PRIVILEGES, TOKEN_ADJUST_SESSIONID, TOKEN_ALL_ACCESS,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_GROUPS, TOKEN_PRIVILEGES, TOKEN_QUERY,
    TokenLogonSid, TokenPrimary, WRITE_RESTRICTED, WinBuiltinAdministratorsSid,
    WinRestrictedCodeSid, WinWorldSid,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::acl::Sid;

/// The largest a `SID` can be.
const MAX_SID_SIZE: usize = 68;

/// The token access a launch needs.
const TOKEN_ACCESS: u32 = TOKEN_QUERY
    | TOKEN_DUPLICATE
    | TOKEN_ASSIGN_PRIMARY
    | TOKEN_ADJUST_DEFAULT
    | TOKEN_ADJUST_SESSIONID
    | TOKEN_ADJUST_PRIVILEGES;

/// A restricted version of the current process token.
///
/// The token disables the administrators group and every privilege, is a LUA
/// token, and is write restricted with the sandbox capability SID, `Everyone`,
/// and `RESTRICTED` as its restricting groups. A write is allowed only where a
/// restricting group is granted, so the sandbox can write inside the paths its
/// policy opens and nowhere else. Reads are not checked against the restricting
/// groups, so this token cannot deny reads. It is dropped by closing the handle.
#[derive(Debug)]
pub struct RestrictedToken {
    handle: HANDLE,
}

impl RestrictedToken {
    /// Build the token from the current process token, restricted to
    /// `capability`.
    ///
    /// Because the token is a restricted version of the caller's own primary
    /// token, creating a process under it needs no elevation. The bypass
    /// traverse privilege is re-enabled so the sandbox can walk directories it
    /// may not list.
    ///
    /// # Errors
    ///
    /// Returns the last operating system error when a token or SID cannot be
    /// created.
    pub fn create(capability: &Sid) -> io::Result<Self> {
        let mut administrators = well_known_sid(WinBuiltinAdministratorsSid)?;
        let mut everyone = well_known_sid(WinWorldSid)?;
        let mut restricted_code = well_known_sid(WinRestrictedCodeSid)?;

        let disable = [SID_AND_ATTRIBUTES {
            Sid: administrators.as_mut_ptr().cast(),
            Attributes: 0,
        }];
        let restrict = [
            SID_AND_ATTRIBUTES {
                Sid: capability.as_ptr(),
                Attributes: 0,
            },
            SID_AND_ATTRIBUTES {
                Sid: everyone.as_mut_ptr().cast(),
                Attributes: 0,
            },
            SID_AND_ATTRIBUTES {
                Sid: restricted_code.as_mut_ptr().cast(),
                Attributes: 0,
            },
        ];

        // SAFETY: token and SID list pointers are valid and the SID buffers outlive the call.
        unsafe {
            let mut process_token: HANDLE = ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_ACCESS, &raw mut process_token) == 0 {
                return Err(io::Error::last_os_error());
            }

            let mut restricted: HANDLE = ptr::null_mut();
            let created = CreateRestrictedToken(
                process_token,
                DISABLE_MAX_PRIVILEGE | LUA_TOKEN | WRITE_RESTRICTED,
                u32::try_from(disable.len()).unwrap_or(u32::MAX),
                disable.as_ptr(),
                0,
                ptr::null(),
                u32::try_from(restrict.len()).unwrap_or(u32::MAX),
                restrict.as_ptr(),
                &raw mut restricted,
            );
            CloseHandle(process_token);
            if created == 0 {
                return Err(io::Error::last_os_error());
            }

            if let Err(error) = enable_bypass_traverse(restricted) {
                CloseHandle(restricted);
                return Err(error);
            }

            let mut handle: HANDLE = ptr::null_mut();
            let duplicated = DuplicateTokenEx(
                restricted,
                TOKEN_ALL_ACCESS,
                ptr::null(),
                SecurityImpersonation,
                TokenPrimary,
                &raw mut handle,
            );
            let error = io::Error::last_os_error();
            CloseHandle(restricted);
            if duplicated == 0 {
                return Err(error);
            }
            Ok(Self { handle })
        }
    }

    /// Build a restricted token for the elevated command runner.
    ///
    /// The runner already runs as the sandbox account. This restricts that
    /// token with the capability SID, `Everyone`, and the logon session SID, so
    /// writes require both the account's ACL and a grant to one of those
    /// restricting SIDs.
    ///
    /// # Errors
    ///
    /// Returns the last operating system error when a token or SID cannot be
    /// created or the logon SID cannot be read.
    pub fn create_elevated(capability: &Sid) -> io::Result<Self> {
        // SAFETY: OpenProcessToken receives a valid pseudo-handle and out-pointer.
        unsafe {
            let mut process_token: HANDLE = ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_ACCESS, &raw mut process_token) == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut size = 0u32;
            // SAFETY: the token handle is valid and the size out-pointer is writable.
            let queried = GetTokenInformation(
                process_token,
                TokenLogonSid,
                ptr::null_mut(),
                0,
                &raw mut size,
            );
            if queried == 0 && io::Error::last_os_error().raw_os_error() != Some(122) {
                let error = io::Error::last_os_error();
                // SAFETY: the handle was returned by OpenProcessToken.
                CloseHandle(process_token);
                return Err(error);
            }
            let words = usize::try_from(size)
                .unwrap_or(0)
                .div_ceil(std::mem::size_of::<usize>());
            let mut storage = vec![0usize; words];
            let buffer =
                std::slice::from_raw_parts_mut(storage.as_mut_ptr().cast::<u8>(), size as usize);
            // SAFETY: the buffer and size are valid for TokenLogonSid.
            let ok = GetTokenInformation(
                process_token,
                TokenLogonSid,
                buffer.as_mut_ptr().cast(),
                size,
                &raw mut size,
            );
            if ok == 0 {
                let error = io::Error::last_os_error();
                // SAFETY: the handle was returned by OpenProcessToken.
                CloseHandle(process_token);
                return Err(error);
            }
            // SAFETY: GetTokenInformation wrote a TOKEN_GROUPS structure into the aligned storage.
            let groups = &*storage.as_ptr().cast::<TOKEN_GROUPS>();
            let logon = if groups.GroupCount > 0 {
                Some(groups.Groups[0].Sid)
            } else {
                None
            };
            let mut everyone = well_known_sid(WinWorldSid)?;
            let mut restrict = vec![SID_AND_ATTRIBUTES {
                Sid: capability.as_ptr(),
                Attributes: 0,
            }];
            if let Some(logon) = logon {
                restrict.push(SID_AND_ATTRIBUTES {
                    Sid: logon,
                    Attributes: 0,
                });
            }
            restrict.push(SID_AND_ATTRIBUTES {
                Sid: everyone.as_mut_ptr().cast(),
                Attributes: 0,
            });
            let mut restricted: HANDLE = ptr::null_mut();
            let created = CreateRestrictedToken(
                process_token,
                DISABLE_MAX_PRIVILEGE | LUA_TOKEN | WRITE_RESTRICTED,
                0,
                ptr::null(),
                0,
                ptr::null(),
                u32::try_from(restrict.len()).unwrap_or(u32::MAX),
                restrict.as_ptr(),
                &raw mut restricted,
            );
            // SAFETY: the handle was returned by OpenProcessToken.
            CloseHandle(process_token);
            if created == 0 {
                return Err(io::Error::last_os_error());
            }
            if let Err(error) = enable_bypass_traverse(restricted) {
                // SAFETY: the handle was returned by CreateRestrictedToken.
                CloseHandle(restricted);
                return Err(error);
            }
            let mut handle: HANDLE = ptr::null_mut();
            let duplicated = DuplicateTokenEx(
                restricted,
                TOKEN_ALL_ACCESS,
                ptr::null(),
                SecurityImpersonation,
                TokenPrimary,
                &raw mut handle,
            );
            let error = io::Error::last_os_error();
            // SAFETY: the handle was returned by CreateRestrictedToken.
            CloseHandle(restricted);
            if duplicated == 0 {
                return Err(error);
            }
            Ok(Self { handle })
        }
    }

    /// Whether the operating system marks the token as restricted.
    #[must_use]
    pub fn is_restricted(&self) -> bool {
        // SAFETY: the Win32 API receives valid handles, buffers, and null-terminated strings.
        unsafe { IsTokenRestricted(self.handle) != 0 }
    }

    /// The raw token handle.
    #[must_use]
    pub fn handle(&self) -> HANDLE {
        self.handle
    }
}

impl Drop for RestrictedToken {
    fn drop(&mut self) {
        // SAFETY: the handle was returned by a Win32 API and is owned by this code.
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

/// Re-enable the bypass traverse privilege on a freshly disabled token.
unsafe fn enable_bypass_traverse(token: HANDLE) -> io::Result<()> {
    let name: Vec<u16> = "SeChangeNotifyPrivilege"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut luid = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    // SAFETY: the zeroed struct is a valid Win32 startup or attribute structure.
    if unsafe { LookupPrivilegeValueW(ptr::null(), name.as_ptr(), &raw mut luid) } == 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: the zeroed struct is a valid Win32 startup or attribute structure.
    let mut privileges: TOKEN_PRIVILEGES = unsafe { std::mem::zeroed() };
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0] = LUID_AND_ATTRIBUTES {
        Luid: luid,
        Attributes: SE_PRIVILEGE_ENABLED,
    };
    // SAFETY: token is valid and the privilege array is properly initialized.
    unsafe {
        SetLastError(0);
        if AdjustTokenPrivileges(
            token,
            0,
            &raw const privileges,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error().unwrap_or(0) != 0 {
        return Err(error);
    }
    Ok(())
}

fn well_known_sid(kind: i32) -> io::Result<Vec<u8>> {
    let mut buffer = vec![0u8; MAX_SID_SIZE];
    let mut size = u32::try_from(MAX_SID_SIZE).expect("a SID fits in a u32");
    // SAFETY: the SID buffer has space for MAX_SID_SIZE bytes and the size pointer is valid.
    let created = unsafe {
        CreateWellKnownSid(
            kind,
            ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &raw mut size,
        )
    };
    if created == 0 {
        return Err(io::Error::last_os_error());
    }
    buffer.truncate(size as usize);
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::RestrictedToken;
    use crate::acl::Sid;

    fn capability() -> Sid {
        Sid::from_string("S-1-5-21-1-2-3-4").expect("capability sid")
    }

    #[test]
    fn a_new_token_is_restricted() {
        let token = RestrictedToken::create(&capability()).expect("create the restricted token");
        assert!(token.is_restricted());
    }
}
