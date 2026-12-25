//! Read the provisioned sandbox account and its password.

use std::io;
use std::ptr;

use base64::Engine;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HLOCAL, LocalFree};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CryptUnprotectData,
};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};

/// The sandbox account and its password.
#[derive(Debug, Clone)]
pub struct SandboxCredentials {
    /// The local account name.
    pub user: String,
    /// The account password.
    pub password: String,
}

/// Read the account and password written by the setup script.
///
/// # Errors
///
/// Returns the operating system error when the registry value is missing or the
/// password cannot be unprotected.
pub fn read() -> io::Result<SandboxCredentials> {
    let user = read_string("SandboxUser")?;
    let encoded = read_string("SandboxPassword")?;
    let protected = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let password = unprotect(&protected)?;
    Ok(SandboxCredentials { user, password })
}

fn read_string(name: &str) -> io::Result<String> {
    let subkey: Vec<u16> = "SOFTWARE\\mkbox"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let value: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();

    let mut size: u32 = 0;
    // SAFETY: the Win32 API receives valid handles, buffers, and null-terminated strings.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut size,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }

    let mut buffer = vec![0u16; (size as usize / 2) + 1];
    let mut size = u32::try_from(buffer.len() * 2).unwrap_or(u32::MAX);
    // SAFETY: the Win32 API receives valid handles, buffers, and null-terminated strings.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &raw mut size,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }

    let length = buffer
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(buffer.len());
    Ok(String::from_utf16_lossy(&buffer[..length]))
}

fn unprotect(protected: &[u8]) -> io::Result<String> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(protected.len()).unwrap_or(u32::MAX),
        pbData: protected.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: the ciphertext blob and output descriptor are valid.
    let ok = unsafe {
        CryptUnprotectData(
            &raw const input,
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_LOCAL_MACHINE,
            &raw mut output,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the pointer came from a Win32 LocalAlloc family function.
    let bytes = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) };
    let text = String::from_utf8_lossy(bytes).into_owned();
    // SAFETY: the pointer came from a Win32 LocalAlloc family function.
    unsafe { LocalFree(output.pbData as HLOCAL) };
    Ok(text)
}
