//! The capability SID an account-free sandbox may write through.
//!
//! The restricted token carries this SID as a restricting group, and the
//! filesystem policy grants or denies it on write paths. It is stored per user
//! so repeated runs reuse the same access entries instead of piling new ones up.

use std::io;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};

use crate::acl::Sid;

/// The file the capability SID is stored in, under the user's local data.
const STORE: &str = "cap-sid";

/// Read the capability SID, creating and storing a random one the first time.
///
/// # Errors
///
/// Returns the operating system error when the store cannot be read or written,
/// or when a random SID cannot be generated.
pub fn current() -> io::Result<Sid> {
    let path = store_path();
    if let Ok(text) = std::fs::read_to_string(&path)
        && let Ok(sid) = Sid::from_string(text.trim())
    {
        return Ok(sid);
    }
    let sid = random()?;
    write(&path, &sid)?;
    Ok(sid)
}

fn store_path() -> PathBuf {
    // Fall back to the temp directory so a missing profile directory does not
    // stop the account-free tier.
    let base = std::env::var_os("LOCALAPPDATA").map_or_else(std::env::temp_dir, PathBuf::from);
    base.join("mkbox").join(STORE)
}

fn write(path: &Path, sid: &Sid) -> io::Result<()> {
    if let Some(directory) = path.parent() {
        std::fs::create_dir_all(directory)?;
    }
    std::fs::write(path, sid.to_string()?)
}

fn random() -> io::Result<Sid> {
    let mut bytes = [0u8; 16];
    // SAFETY: the buffer pointer and length are valid for the requested random bytes.
    let status = unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            bytes.as_mut_ptr(),
            u32::try_from(bytes.len()).unwrap_or(u32::MAX),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(io::Error::other(format!(
            "BCryptGenRandom failed with {status:#x}"
        )));
    }
    let word = |start: usize| -> u32 {
        u32::from_le_bytes([
            bytes[start],
            bytes[start + 1],
            bytes[start + 2],
            bytes[start + 3],
        ])
    };
    Sid::from_string(&format!(
        "S-1-5-21-{}-{}-{}-{}",
        word(0),
        word(4),
        word(8),
        word(12)
    ))
}

#[cfg(test)]
mod tests {
    use super::current;

    #[test]
    fn a_fresh_capability_sid_is_random_and_valid() {
        let sid = super::random().expect("a random sid");
        assert!(sid.to_string().expect("string").starts_with("S-1-5-21-"));
    }

    #[test]
    fn the_capability_sid_is_stable() {
        let first = current().expect("a capability sid");
        let second = current().expect("the same capability sid");
        assert_eq!(first, second);
        assert!(
            first.to_string().expect("string").starts_with("S-1-5-"),
            "unexpected capability sid string"
        );
    }
}
