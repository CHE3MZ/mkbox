//! Create a restricted token for the current process.

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, CreateWellKnownSid, DISABLE_MAX_PRIVILEGE, IsTokenRestricted, LUA_TOKEN,
    SID_AND_ATTRIBUTES, TOKEN_DUPLICATE, TOKEN_QUERY, WRITE_RESTRICTED,
    WinBuiltinAdministratorsSid, WinRestrictedCodeSid, WinWorldSid,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// The largest a `SID` can be.
const MAX_SID_SIZE: usize = 68;

/// A restricted version of the current process token.
///
/// The token disables the administrators group and every privilege, is a LUA
/// token, and is write restricted with `Everyone` and `RESTRICTED` as its
/// restricting groups. It is dropped by closing the handle.
#[derive(Debug)]
pub struct RestrictedToken {
    handle: HANDLE,
}

impl RestrictedToken {
    /// Build the token from the current process token.
    ///
    /// # Errors
    ///
    /// Returns the last operating system error when a token or SID cannot be
    /// created.
    pub fn create() -> io::Result<Self> {
        let mut administrators = well_known_sid(WinBuiltinAdministratorsSid)?;
        let mut everyone = well_known_sid(WinWorldSid)?;
        let mut restricted = well_known_sid(WinRestrictedCodeSid)?;

        let disable = [SID_AND_ATTRIBUTES {
            Sid: administrators.as_mut_ptr().cast(),
            Attributes: 0,
        }];
        let restrict = [
            SID_AND_ATTRIBUTES {
                Sid: everyone.as_mut_ptr().cast(),
                Attributes: 0,
            },
            SID_AND_ATTRIBUTES {
                Sid: restricted.as_mut_ptr().cast(),
                Attributes: 0,
            },
        ];

        unsafe {
            let mut process_token: HANDLE = ptr::null_mut();
            if OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_DUPLICATE,
                &raw mut process_token,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }

            let mut handle: HANDLE = ptr::null_mut();
            let result = CreateRestrictedToken(
                process_token,
                DISABLE_MAX_PRIVILEGE | LUA_TOKEN | WRITE_RESTRICTED,
                1,
                disable.as_ptr(),
                0,
                ptr::null(),
                2,
                restrict.as_ptr(),
                &raw mut handle,
            );
            let error = io::Error::last_os_error();
            CloseHandle(process_token);
            if result == 0 {
                return Err(error);
            }
            Ok(Self { handle })
        }
    }

    /// Whether the operating system marks the token as restricted.
    #[must_use]
    pub fn is_restricted(&self) -> bool {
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
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

fn well_known_sid(kind: i32) -> io::Result<Vec<u8>> {
    let mut buffer = vec![0u8; MAX_SID_SIZE];
    let mut size = u32::try_from(MAX_SID_SIZE).expect("a SID fits in a u32");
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
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::RestrictedToken;

    #[test]
    fn a_new_token_is_restricted() {
        let token = RestrictedToken::create().expect("create the restricted token");
        assert!(token.is_restricted());
    }
}
