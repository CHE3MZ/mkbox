//! A private desktop for a sandboxed process.

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CreateDesktopW, GetProcessWindowStation, HDESK,
};

use crate::acl::Sid;

/// The desktop access mask.
const DESKTOP_ALL_ACCESS: u32 = 0x000F_01FF;
/// Window station rights that let the account attach and read, but not change
/// the station's access list.
const WINSTA_GRANT: u32 = 0x0002_037F;
/// Grants the desktop to the restricting groups a sandboxed token checks against.
const DESKTOP_SDDL: &str = "D:(A;;GA;;;WD)(A;;GA;;;SY)";

/// Grant the sandbox account rights on the current window station.
///
/// When `lpDesktop` names a desktop, the logon service skips the window station
/// grant it would otherwise make, and the account fails to initialize its user
/// DLLs without one.
///
/// # Errors
///
/// Returns the operating system error when the station or its access list
/// cannot be reached.
pub fn grant_on_window_station(sid: &Sid) -> io::Result<()> {
    // SAFETY: returns a handle owned by the process, which is not closed here.
    let station = unsafe { GetProcessWindowStation() };
    if station.is_null() {
        return Err(io::Error::last_os_error());
    }
    crate::acl::grant_user_object(station, sid, WINSTA_GRANT)
}

/// A desktop owned by the parent and granted to the sandbox's restricting
/// groups, so a restricted token can start a process on it.
#[derive(Debug)]
pub struct PrivateDesktop {
    handle: HDESK,
    startup: Vec<u16>,
}

impl PrivateDesktop {
    /// Create a new private desktop.
    ///
    /// # Errors
    ///
    /// Returns the last operating system error when the security descriptor or
    /// the desktop cannot be created.
    pub fn create() -> io::Result<Self> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let name = format!("mkbox-desktop-{}-{stamp}", std::process::id());
        let name_wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let sddl: Vec<u16> = DESKTOP_SDDL
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: the Win32 API receives valid handles, buffers, and null-terminated strings.
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &raw mut descriptor,
                ptr::null_mut(),
            )
        };
        if converted == 0 {
            return Err(io::Error::last_os_error());
        }

        let attributes = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        // SAFETY: the name and attributes are valid and the returned handle is owned here.
        let handle = unsafe {
            CreateDesktopW(
                name_wide.as_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                DESKTOP_ALL_ACCESS,
                &raw const attributes,
            )
        };
        // SAFETY: the pointer came from a Win32 LocalAlloc family function.
        unsafe { LocalFree(descriptor as HLOCAL) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }

        let startup: Vec<u16> = format!("Winsta0\\{name}")
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        Ok(Self { handle, startup })
    }

    /// The `lpDesktop` value for `STARTUPINFOW`.
    pub fn startup_desktop(&mut self) -> *mut u16 {
        self.startup.as_mut_ptr()
    }
}

impl Drop for PrivateDesktop {
    fn drop(&mut self) {
        // SAFETY: the desktop handle was returned by this module.
        unsafe {
            CloseDesktop(self.handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::PrivateDesktop;

    #[test]
    fn a_private_desktop_is_created() {
        let mut desktop = PrivateDesktop::create().expect("create the private desktop");
        assert!(!desktop.startup_desktop().is_null());
    }

    #[test]
    fn the_current_window_station_can_be_granted() {
        let sid = crate::acl::Sid::current_user().expect("current user");
        super::grant_on_window_station(&sid).expect("grant on the window station");
    }
}
