//! Deserialize a config file into a [`SandboxPolicy`].
//!
//! The policy types are the primary interface. This module is the file format
//! layer: it reads the documented shape, rejects unknown fields, and produces a
//! policy that the rest of the crate works with.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, Visitor};

use crate::backend::Selection;
use crate::error::{Result, SandboxError};
use crate::policy::{
    DomainRule, FilesystemPolicy, IpCidr, NetworkPolicy, PathEntry, SandboxPolicy,
};

/// The only config schema version this release accepts.
pub const CONFIG_VERSION: u32 = 1;

/// The backend name as written in a config file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BackendName {
    /// Pick the strongest backend the host supports.
    #[default]
    Auto,
    /// The standard backend for the platform.
    Standard,
    /// The Windows PSEC backend.
    Psec,
}

impl From<BackendName> for Selection {
    fn from(name: BackendName) -> Self {
        match name {
            BackendName::Auto => Selection::Auto,
            BackendName::Standard => Selection::Standard,
            BackendName::Psec => Selection::Psec,
        }
    }
}

/// A parsed config file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The schema version. Only [`CONFIG_VERSION`] is supported.
    pub version: u32,
    /// The backend the caller asked for.
    #[serde(default)]
    pub backend: BackendName,
    /// Named policies selected with a profile.
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileConfig>,
    /// The default filesystem policy.
    #[serde(default)]
    pub filesystem: FilesystemConfig,
    /// The default network policy.
    #[serde(default)]
    pub network: NetworkConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: CONFIG_VERSION,
            backend: BackendName::default(),
            profiles: BTreeMap::new(),
            filesystem: FilesystemConfig::default(),
            network: NetworkConfig::default(),
        }
    }
}

impl Config {
    /// The backend selection the config asks for.
    #[must_use]
    pub fn selection(&self) -> Selection {
        self.backend.into()
    }

    /// Build the policy for this config, optionally using a named profile.
    ///
    /// A selected profile replaces the filesystem block and the network block
    /// it provides. A block the profile leaves out falls back to the default
    /// block, and blocks are never merged field by field.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::InvalidConfig`] for an unsupported version or an
    /// unknown profile, and any policy validation error.
    pub fn policy(&self, profile: Option<&str>) -> Result<SandboxPolicy> {
        if self.version != CONFIG_VERSION {
            return Err(SandboxError::InvalidConfig(format!(
                "unsupported config version {} (expected {CONFIG_VERSION})",
                self.version
            )));
        }

        let (filesystem, network) = match profile {
            Some(name) => {
                let selected = self.profiles.get(name).ok_or_else(|| {
                    SandboxError::InvalidConfig(format!("unknown profile \"{name}\""))
                })?;
                (
                    selected
                        .filesystem
                        .as_ref()
                        .unwrap_or(&self.filesystem)
                        .to_policy(),
                    selected
                        .network
                        .as_ref()
                        .unwrap_or(&self.network)
                        .to_policy(),
                )
            }
            None => (self.filesystem.to_policy(), self.network.to_policy()),
        };

        let policy = SandboxPolicy {
            filesystem,
            network,
        };
        policy.validate()?;
        Ok(policy)
    }
}

/// The filesystem block of a config file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemConfig {
    /// Paths that may not be read.
    #[serde(default)]
    pub deny_read: Vec<PathEntry>,
    /// Paths re-allowed for reading inside a denied region.
    #[serde(default)]
    pub allow_read: Vec<PathEntry>,
    /// Paths that may be written.
    #[serde(default)]
    pub allow_write: Vec<PathEntry>,
    /// Paths that may not be written.
    #[serde(default)]
    pub deny_write: Vec<PathEntry>,
}

impl FilesystemConfig {
    /// Convert this block into a policy.
    #[must_use]
    pub fn to_policy(&self) -> FilesystemPolicy {
        FilesystemPolicy {
            deny_read: self.deny_read.clone(),
            allow_read: self.allow_read.clone(),
            allow_write: self.allow_write.clone(),
            deny_write: self.deny_write.clone(),
        }
    }
}

/// The network block of a config file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    /// Hosts the sandbox may reach.
    #[serde(default)]
    pub allowed_domains: Vec<DomainRule>,
    /// Hosts the sandbox may not reach.
    #[serde(default)]
    pub denied_domains: Vec<DomainRule>,
    /// Whether the sandbox may bind and connect to local ports directly.
    #[serde(default)]
    pub allow_local_binding: bool,
    /// Unix socket paths the sandbox may use.
    #[serde(default)]
    pub allow_unix_sockets: Vec<PathBuf>,
    /// Address ranges an allowed hostname must not resolve to.
    #[serde(default)]
    pub deny_resolved_addresses: Vec<IpCidr>,
}

impl NetworkConfig {
    /// Convert this block into a policy.
    #[must_use]
    pub fn to_policy(&self) -> NetworkPolicy {
        NetworkPolicy {
            allowed_domains: self.allowed_domains.clone(),
            denied_domains: self.denied_domains.clone(),
            allow_local_binding: self.allow_local_binding,
            allow_unix_sockets: self.allow_unix_sockets.clone(),
            deny_resolved_addresses: self.deny_resolved_addresses.clone(),
        }
    }
}

/// One named profile.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileConfig {
    /// The filesystem block this profile provides, if any.
    #[serde(default)]
    pub filesystem: Option<FilesystemConfig>,
    /// The network block this profile provides, if any.
    #[serde(default)]
    pub network: Option<NetworkConfig>,
}

impl<'de> Deserialize<'de> for PathEntry {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(PathEntryVisitor)
    }
}

struct PathEntryVisitor;

impl<'de> Visitor<'de> for PathEntryVisitor {
    type Value = PathEntry;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a glob string, { path, literal: true }, or { all: true }")
    }

    fn visit_str<E>(self, value: &str) -> std::result::Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(PathEntry::Glob(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> std::result::Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(PathEntry::Glob(value))
    }

    fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut path: Option<PathBuf> = None;
        let mut literal: Option<bool> = None;
        let mut all: Option<bool> = None;

        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "path" => {
                    if path.is_some() {
                        return Err(de::Error::duplicate_field("path"));
                    }
                    path = Some(map.next_value()?);
                }
                "literal" => {
                    if literal.is_some() {
                        return Err(de::Error::duplicate_field("literal"));
                    }
                    literal = Some(map.next_value()?);
                }
                "all" => {
                    if all.is_some() {
                        return Err(de::Error::duplicate_field("all"));
                    }
                    all = Some(map.next_value()?);
                }
                other => {
                    return Err(de::Error::unknown_field(other, &["path", "literal", "all"]));
                }
            }
        }

        match (path, literal, all) {
            (Some(path), Some(true), None) => Ok(PathEntry::Literal(path)),
            (None, None, Some(true)) => Ok(PathEntry::All),
            (Some(_), Some(false), _) | (None, None, Some(false)) => Err(de::Error::custom(
                "literal and all must be true when they are present",
            )),
            _ => Err(de::Error::custom(
                "expected { path, literal: true } or { all: true }",
            )),
        }
    }
}

impl<'de> Deserialize<'de> for DomainRule {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for IpCidr {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::{BackendName, CONFIG_VERSION, Config};
    use crate::backend::Selection;
    use crate::policy::PathEntry;
    use std::path::PathBuf;

    fn parse(json: &str) -> Config {
        serde_json::from_str(json).expect("config should parse")
    }

    #[test]
    fn a_minimal_config_uses_safe_defaults() {
        let config = parse(r#"{"version": 1}"#);
        assert_eq!(config.version, CONFIG_VERSION);
        assert_eq!(config.backend, BackendName::Auto);
        assert_eq!(config.selection(), Selection::Auto);

        let policy = config.policy(None).expect("policy should build");
        assert_eq!(policy.filesystem.allow_write, Vec::new());
        assert_eq!(policy.network.allowed_domains, Vec::new());
    }

    #[test]
    fn path_entries_accept_all_three_forms() {
        let config = parse(
            r#"{
                "version": 1,
                "filesystem": {
                    "deny_read": [
                        "**/.env",
                        { "path": "/tmp/work", "literal": true },
                        { "all": true }
                    ]
                }
            }"#,
        );
        let policy = config.policy(None).expect("policy should build");
        assert_eq!(policy.filesystem.deny_read.len(), 3);
        assert_eq!(policy.filesystem.deny_read[0], PathEntry::glob("**/.env"));
        assert_eq!(
            policy.filesystem.deny_read[1],
            PathEntry::Literal(PathBuf::from("/tmp/work"))
        );
        assert_eq!(policy.filesystem.deny_read[2], PathEntry::All);
    }

    #[test]
    fn domain_rules_are_parsed() {
        let config = parse(
            r#"{
                "version": 1,
                "network": { "allowed_domains": ["github.com", "*.github.com:443"] }
            }"#,
        );
        let policy = config.policy(None).expect("policy should build");
        assert_eq!(policy.network.allowed_domains.len(), 2);
        assert!(policy.network.allowed_domains[0].matches("github.com", 443));
        assert!(policy.network.allowed_domains[1].matches("api.github.com", 443));
    }

    #[test]
    fn a_profile_replaces_the_block_it_provides() {
        let config = parse(
            r#"{
                "version": 1,
                "filesystem": { "allow_write": ["."] },
                "profiles": {
                    "read-only": { "filesystem": { "allow_write": [] } }
                }
            }"#,
        );
        let policy = config
            .policy(Some("read-only"))
            .expect("profile should build");
        assert_eq!(policy.filesystem.allow_write, Vec::new());
    }

    #[test]
    fn a_missing_block_falls_back_to_the_default() {
        let config = parse(
            r#"{
                "version": 1,
                "filesystem": { "allow_write": ["."] },
                "profiles": {
                    "net-only": { "network": { "allowed_domains": ["example.com"] } }
                }
            }"#,
        );
        let policy = config
            .policy(Some("net-only"))
            .expect("profile should build");
        assert_eq!(policy.filesystem.allow_write.len(), 1);
        assert_eq!(policy.network.allowed_domains.len(), 1);
    }

    #[test]
    fn an_unknown_profile_is_rejected() {
        let config = parse(r#"{"version": 1}"#);
        assert!(config.policy(Some("nope")).is_err());
    }

    #[test]
    fn an_unsupported_version_is_rejected() {
        let config = parse(r#"{"version": 2}"#);
        assert!(config.policy(None).is_err());
    }

    #[test]
    fn unknown_top_level_fields_are_rejected() {
        assert!(serde_json::from_str::<Config>(r#"{"version": 1, "bogus": true}"#).is_err());
    }

    #[test]
    fn unknown_filesystem_fields_are_rejected() {
        let json = r#"{"version": 1, "filesystem": { "deny_rad": [] }}"#;
        assert!(serde_json::from_str::<Config>(json).is_err());
    }

    #[test]
    fn a_bad_domain_rule_is_rejected() {
        let json = r#"{"version": 1, "network": { "allowed_domains": ["bad host"] }}"#;
        assert!(serde_json::from_str::<Config>(json).is_err());
    }

    #[test]
    fn a_path_object_must_use_true() {
        for json in [
            r#"{"version": 1, "filesystem": { "deny_read": [{ "path": "/x", "literal": false }] }}"#,
            r#"{"version": 1, "filesystem": { "deny_read": [{ "all": false }] }}"#,
        ] {
            assert!(serde_json::from_str::<Config>(json).is_err());
        }
    }

    #[test]
    fn a_path_object_rejects_unknown_keys() {
        let json = r#"{"version": 1, "filesystem": { "deny_read": [{ "path": "/x", "literal": true, "x": 1 }] }}"#;
        assert!(serde_json::from_str::<Config>(json).is_err());
    }

    #[test]
    fn backend_names_map_to_selections() {
        assert_eq!(
            parse(r#"{"version": 1, "backend": "auto"}"#).selection(),
            Selection::Auto
        );
        assert_eq!(
            parse(r#"{"version": 1, "backend": "standard"}"#).selection(),
            Selection::Standard
        );
        assert_eq!(
            parse(r#"{"version": 1, "backend": "psec"}"#).selection(),
            Selection::Psec
        );
    }
}
