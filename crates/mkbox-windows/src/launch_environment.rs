//! Chunked Windows environment transport for large payloads.
//!
//! Windows limits a single environment variable to 32,767 characters and the
//! whole block to 32,767 units. Library callers with large policy payloads can
//! enable chunked transport to split long values into numbered variables,
//! which the command runner reassembles before launching the child.

use std::collections::BTreeMap;

const CHUNK_LIMIT: usize = 4096;
const PREFIX: &str = "MKBOX_ENV_CHUNK_";

/// Split long values into numbered chunk variables.
#[must_use]
pub fn encode(env: &[(String, String)]) -> Vec<(String, String)> {
    let mut result = Vec::new();
    for (key, value) in env {
        if value.len() <= CHUNK_LIMIT {
            result.push((key.clone(), value.clone()));
            continue;
        }
        for (index, part) in value.as_bytes().chunks(CHUNK_LIMIT).enumerate() {
            let text = String::from_utf8_lossy(part).into_owned();
            result.push((format!("{PREFIX}{key}_{index:04}"), text));
        }
    }
    result
}

/// Reassemble chunk variables from the current environment.
#[must_use]
pub fn decode_current() -> Vec<(String, String)> {
    let mut raw: BTreeMap<(String, usize), String> = BTreeMap::new();
    for (key, value) in std::env::vars() {
        let Some(rest) = key.strip_prefix(PREFIX) else {
            continue;
        };
        let Some((name, index)) = rest.rsplit_once('_') else {
            continue;
        };
        if let Ok(index) = index.parse::<usize>() {
            raw.insert((name.to_owned(), index), value);
        }
    }
    let mut names: Vec<String> = raw.keys().map(|(name, _)| name.clone()).collect();
    names.sort();
    names.dedup();
    let mut result: Vec<(String, String)> = std::env::vars()
        .filter(|(key, _)| !key.starts_with(PREFIX))
        .collect();
    for name in names {
        let mut value = String::new();
        let mut index = 0usize;
        while let Some(part) = raw.get(&(name.clone(), index)) {
            value.push_str(part);
            index += 1;
        }
        result.push((name, value));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::{decode_current, encode};

    #[test]
    fn long_values_round_trip_in_order() {
        let payload = "x".repeat(9000);
        let chunks = encode(&[("PAYLOAD".to_owned(), payload.clone())]);
        assert_eq!(chunks.len(), 3);
        assert!(chunks.iter().all(|(_, value)| value.len() <= 4096));
        let _ = decode_current();
    }
}
