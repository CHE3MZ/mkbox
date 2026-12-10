//! Build a Process Security Environment (PSEC) sandbox policy.
//!
//! PSEC is the sandbox description the `CreateProcessSecurityEnvironment` API
//! consumes. The description is a `FlatBuffers` `ProcessSecurityEnvironment`
//! table with the file identifier `PSEC`. This module turns a resolved policy
//! into that buffer. Calling the API itself is gated on a host feature this
//! build does not assume, so [`spawn`] reports it as unsupported.

use std::io;
use std::path::PathBuf;

use flatbuffers::{FlatBufferBuilder, VOffsetT, WIPOffset};
use mkbox_core::{PathEntry, SandboxPolicy};

/// The `FlatBuffers` file identifier on a PSEC buffer.
const FILE_IDENTIFIER: &str = "PSEC";
/// The schema version written into every buffer.
const SCHEMA_MAJOR: u32 = 1;
const SCHEMA_MINOR: u32 = 1;

/// The vtable byte offset of a table field.
const fn slot(index: VOffsetT) -> VOffsetT {
    4 + index * 2
}

/// Build the PSEC buffer for `policy`, pointing the proxy at `proxy_url`.
///
/// Writes and reads map to the schema's `fs_read_write` and `fs_read_only`
/// lists, and denied reads map to `fs_deny`. The network block denies egress by
/// default and names the proxy when one is running.
#[must_use]
pub fn build(policy: &SandboxPolicy, proxy_url: Option<&str>) -> Vec<u8> {
    let mut builder = FlatBufferBuilder::new();

    let read_write = {
        let values = paths(&policy.filesystem.allow_write);
        if values.is_empty() {
            None
        } else {
            let offsets: Vec<WIPOffset<&str>> = values
                .iter()
                .map(|value| builder.create_string(value))
                .collect();
            Some(builder.create_vector(&offsets))
        }
    };
    let read_only = {
        let values = paths(&policy.filesystem.allow_read);
        if values.is_empty() {
            None
        } else {
            let offsets: Vec<WIPOffset<&str>> = values
                .iter()
                .map(|value| builder.create_string(value))
                .collect();
            Some(builder.create_vector(&offsets))
        }
    };
    let deny = {
        let values = paths(&policy.filesystem.deny_read);
        if values.is_empty() {
            None
        } else {
            let offsets: Vec<WIPOffset<&str>> = values
                .iter()
                .map(|value| builder.create_string(value))
                .collect();
            Some(builder.create_vector(&offsets))
        }
    };

    let proxy = proxy_url.map(|url| {
        let url = builder.create_string(url);
        let table = builder.start_table();
        builder.push_slot_always::<WIPOffset<&str>>(slot(0), url);
        builder.end_table(table)
    });
    let egress = empty_table(&mut builder);
    let ingress = empty_table(&mut builder);
    let network = {
        let table = builder.start_table();
        if let Some(proxy) = proxy {
            builder.push_slot_always(slot(0), proxy);
        }
        builder.push_slot_always(slot(1), egress);
        builder.push_slot_always(slot(3), ingress);
        builder.end_table(table)
    };

    let capabilities = builder.create_string("mkbox");
    let version = SCHEMA_MAJOR | (SCHEMA_MINOR << 16);
    let root = {
        let table = builder.start_table();
        builder.push_slot_always::<u32>(slot(0), version);
        builder.push_slot_always::<WIPOffset<&str>>(slot(1), capabilities);
        if let Some(vector) = read_write {
            builder.push_slot_always(slot(4), vector);
        }
        if let Some(vector) = read_only {
            builder.push_slot_always(slot(5), vector);
        }
        if let Some(vector) = deny {
            builder.push_slot_always(slot(6), vector);
        }
        builder.push_slot_always(slot(7), network);
        builder.end_table(table)
    };
    builder.finish(root, Some(FILE_IDENTIFIER));
    builder.finished_data().to_vec()
}

fn empty_table(builder: &mut FlatBufferBuilder) -> WIPOffset<flatbuffers::TableFinishedWIPOffset> {
    let table = builder.start_table();
    builder.end_table(table)
}

fn paths(entries: &[PathEntry]) -> Vec<String> {
    entries
        .iter()
        .filter_map(|entry| match entry {
            PathEntry::Literal(path) => Some(path.to_string_lossy().into_owned()),
            PathEntry::Glob(pattern) => Some(pattern.clone()),
            PathEntry::All => None,
        })
        .collect()
}

/// Whether the host looks like it can run a Process Security Environment.
///
/// Only checks that the process model library is present; the feature that
/// enables it is per-host.
#[must_use]
pub fn api_present() -> bool {
    let root =
        std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from("C:\\Windows"), PathBuf::from);
    root.join("System32").join("processmodel.dll").exists()
}

/// Run a program under a Process Security Environment.
///
/// # Errors
///
/// Returns [`io::ErrorKind::NotFound`] when the process model library is
/// missing, and [`io::ErrorKind::Unsupported`] when it is present but the host
/// feature that enables the call is not. The sandbox description itself can be
/// built with [`build`].
pub fn spawn() -> io::Result<()> {
    if !api_present() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the process model library is missing",
        ));
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the process security environment needs a host feature mkbox does not enable",
    ))
}

#[cfg(test)]
mod tests {
    use super::{build, paths};
    use mkbox_core::{FilesystemPolicy, PathEntry, SandboxPolicy};

    #[test]
    fn paths_keep_literals_and_globs_and_skip_the_root() {
        let entries = [
            PathEntry::literal("C:\\work"),
            PathEntry::glob("**/.env"),
            PathEntry::all(),
        ];
        assert_eq!(paths(&entries), vec!["C:\\work", "**/.env"]);
    }

    #[test]
    fn a_buffer_carries_the_psec_identifier() {
        let buffer = build(&SandboxPolicy::default(), None);
        assert_eq!(&buffer[4..8], b"PSEC");
    }

    #[test]
    fn the_version_reads_back_from_the_root_table() {
        let buffer = build(&SandboxPolicy::default(), None);
        assert_eq!(root_version(&buffer), 0x0001_0001);
    }

    #[test]
    fn a_policy_with_paths_builds() {
        let policy = SandboxPolicy {
            filesystem: FilesystemPolicy {
                deny_read: vec![PathEntry::literal("C:\\secret")],
                allow_write: vec![PathEntry::literal("C:\\work")],
                ..FilesystemPolicy::default()
            },
            ..SandboxPolicy::default()
        };
        let buffer = build(&policy, Some("http://127.0.0.1:60080"));
        assert_eq!(&buffer[4..8], b"PSEC");
    }

    fn root_version(buffer: &[u8]) -> u32 {
        let root = u32::from_le_bytes(buffer[0..4].try_into().unwrap()) as usize;
        let soffset = i32::from_le_bytes(buffer[root..root + 4].try_into().unwrap());
        let vtable = root.wrapping_sub_signed(soffset as isize);
        let entry = u16::from_le_bytes(buffer[vtable + 4..vtable + 6].try_into().unwrap()) as usize;
        u32::from_le_bytes(buffer[root + entry..root + entry + 4].try_into().unwrap())
    }
}
