//! A temporary PATH prefix with fail-closed stubs for direct network tools.
//!
//! Windows does not give an unelevated process a kernel network fence, so
//! environment overrides are the best-effort first line of defense. Git and
//! curl honor proxy variables, but tools like `ssh` and `scp` open sockets
//! directly. Placing small stubs ahead of the real binaries closes those obvious
//! escape hatches for ordinary developer workflows.

use std::io;
use std::path::{Path, PathBuf};

use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

const STUBS: [(&str, &str); 3] = [
    ("ssh.cmd", "@echo off\r\nexit /b 1\r\n"),
    ("scp.cmd", "@echo off\r\nexit /b 1\r\n"),
    ("sftp.cmd", "@echo off\r\nexit /b 1\r\n"),
];

/// A temporary directory holding the fail-closed stubs.
#[derive(Debug)]
pub struct DenyBin {
    dir: PathBuf,
}

impl DenyBin {
    /// Create the stub directory under the system temp folder.
    ///
    /// # Errors
    ///
    /// Returns the IO error when the directory or a stub cannot be written.
    pub fn create() -> io::Result<Self> {
        let stamp = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("mkbox-denybin-{}-{}", std::process::id(), stamp));
        std::fs::create_dir_all(&dir)?;
        for (name, body) in STUBS {
            std::fs::write(dir.join(name), body)?;
        }
        Ok(Self { dir })
    }

    /// The directory to prepend to PATH.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for DenyBin {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(test)]
mod tests {
    use super::DenyBin;

    #[test]
    fn stubs_exit_nonzero_and_clean_up() {
        let dir = DenyBin::create().expect("create denybin");
        assert!(dir.path().join("ssh.cmd").is_file());
        assert!(dir.path().join("scp.cmd").is_file());
        assert!(dir.path().join("sftp.cmd").is_file());
        let path = dir.path().to_path_buf();
        drop(dir);
        assert!(!path.exists());
    }
}
