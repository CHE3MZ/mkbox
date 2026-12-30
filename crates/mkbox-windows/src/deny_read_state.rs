//! Persistent deny-read ACL state for the Windows backend.
//!
//! Deny ACEs stamped for a policy survive after the policy changes unless they
//! are tracked and revoked. This optional module keeps a JSON record of the
//! paths denied for each sandbox SID and synchronizes it on each run, so paths
//! removed from `deny_read` regain their normal permissions.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{Sid, acl, fs};

#[derive(Debug, Default, Serialize, Deserialize)]
struct DenyState {
    principals: BTreeMap<String, Vec<PathBuf>>,
}

/// Synchronize deny-read ACEs for `sid` against `policy`, recording state in
/// `state_path`.
///
/// # Errors
///
/// Returns the IO error when the state file or an ACL cannot be updated.
pub fn sync(policy: &mkbox_core::FilesystemPolicy, sid: &Sid, state_path: &Path) -> io::Result<()> {
    let key = sid.to_string()?;
    let mut state: DenyState = std::fs::read_to_string(state_path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default();
    let mut previous = state.principals.remove(&key).unwrap_or_default();
    previous.sort();
    previous.dedup();

    let mut desired: Vec<PathBuf> = policy
        .deny_read
        .iter()
        .filter_map(|entry| match entry {
            mkbox_core::PathEntry::Literal(path) => Some(path.clone()),
            _ => None,
        })
        .collect();
    desired.sort();
    desired.dedup();

    for path in &desired {
        if !previous.contains(path) && path.exists() {
            acl::deny(path, sid, fs::rights::READ)?;
        }
    }
    for path in &previous {
        if !desired.contains(path) && path.exists() {
            acl::revoke(path, sid)?;
            for entry in &policy.allow_write {
                if let mkbox_core::PathEntry::Literal(allowed) = entry
                    && allowed == path
                {
                    acl::grant(path, sid, fs::rights::WRITE | fs::rights::DELETE)?;
                }
            }
        }
    }

    state.principals.insert(key, desired);
    if let Some(parent) = state_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_string_pretty(&state)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    std::fs::write(state_path, text)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{DenyState, sync};
    use crate::{Sid, acl};

    #[test]
    fn an_empty_policy_clears_previous_denials() {
        let sid = Sid::from_string("S-1-5-21-1-2-3-999").expect("sid");
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("secret.txt");
        std::fs::write(&file, "secret").expect("write file");
        let state_path = dir.path().join("state.json");
        let text = serde_json::to_string(&DenyState {
            principals: BTreeMap::from([(sid.to_string().expect("sid text"), vec![file.clone()])]),
        })
        .expect("serialize");
        std::fs::write(&state_path, text).expect("write state");

        let policy = mkbox_core::FilesystemPolicy::default();
        sync(&policy, &sid, &state_path).expect("sync");
        assert!(!acl::contains(&file, &sid).expect("check acl"));
        let saved: DenyState =
            serde_json::from_str(&std::fs::read_to_string(&state_path).expect("read"))
                .expect("json");
        assert!(saved.principals.values().all(Vec::is_empty));
    }
}
