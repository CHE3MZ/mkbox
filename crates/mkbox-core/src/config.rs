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

use crate::backend::{BackendOptions, LinuxOptions, MacosOptions, Selection, WindowsOptions};
use crate::error::{Result, SandboxError};
use crate::policy::{
    DomainRule, FilesystemPolicy, IpCidr, NetworkPolicy, PathEntry, SandboxPolicy,
};

/// The only config schema version this release accepts.
pub const CONFIG_VERSION: u32 = 1;

/// The backend name as written in a config file.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BackendName {
    /// Pick the strongest backend the host supports.
    #[default]
    Auto,
    /// The Linux bubblewrap backend.
    Bwrap,
    /// The Linux Landlock backend.
    Landlock,
    /// The macOS seatbelt backend.
    Seatbelt,
    /// The Windows PSEC backend.
    Psec,
    /// The provisioned Windows account.
    Elevated,
    /// The account-free Windows backend.
    Restricted,
}

impl From<BackendName> for Selection {
    fn from(name: BackendName) -> Self {
        match name {
            BackendName::Auto => Selection::Auto,
            BackendName::Bwrap => Selection::Bwrap,
            BackendName::Landlock => Selection::Landlock,
            BackendName::Seatbelt => Selection::Seatbelt,
            BackendName::Psec => Selection::Psec,
            BackendName::Elevated => Selection::Elevated,
            BackendName::Restricted => Selection::Restricted,
        }
    }
}

/// A parsed config file.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
    /// The default environment handling.
    #[serde(default)]
    pub environment: EnvironmentConfig,
    /// The default process settings.
    #[serde(default)]
    pub process: ProcessConfig,
    /// How violations are reported.
    #[serde(default)]
    pub violations: ViolationsConfig,
    /// Linux backend tuning.
    #[serde(default)]
    pub linux: LinuxConfig,
    /// macOS backend tuning.
    #[serde(default)]
    pub macos: MacosConfig,
    /// Windows backend tuning.
    #[serde(default)]
    pub windows: WindowsConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: CONFIG_VERSION,
            backend: BackendName::default(),
            profiles: BTreeMap::new(),
            filesystem: FilesystemConfig::default(),
            network: NetworkConfig::default(),
            environment: EnvironmentConfig::default(),
            process: ProcessConfig::default(),
            violations: ViolationsConfig::default(),
            linux: LinuxConfig::default(),
            macos: MacosConfig::default(),
            windows: WindowsConfig::default(),
        }
    }
}

impl Config {
    /// The backend selection the config asks for.
    #[must_use]
    pub fn selection(&self) -> Selection {
        self.backend.into()
    }

    /// The backend tuning this config asks for.
    #[must_use]
    pub fn backend_options(&self) -> BackendOptions {
        BackendOptions {
            pty: false,
            linux: LinuxOptions {
                bwrap_path: self.linux.bwrap_path.clone(),
                landlock: self.linux.landlock,
                allow_nested_user_namespaces: self.linux.allow_nested_user_namespaces,
            },
            macos: MacosOptions {
                allow_apple_events: self.macos.allow_apple_events,
                allow_mach_lookup: self.macos.allow_mach_lookup.clone(),
            },
            windows: WindowsOptions {
                proxy_port_range: self.windows.proxy_range(),
                logon_with_profile: self.windows.logon_with_profile,
                ..WindowsOptions::default()
            },
        }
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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

/// The environment block of a config file.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentConfig {
    /// Whether the child starts from the caller's environment.
    #[serde(default = "default_true")]
    pub inherit: bool,
    /// Variables to set.
    #[serde(default)]
    pub set: BTreeMap<String, String>,
    /// Variables to remove.
    #[serde(default)]
    pub unset: Vec<String>,
}

impl Default for EnvironmentConfig {
    fn default() -> Self {
        Self {
            inherit: true,
            set: BTreeMap::new(),
            unset: Vec::new(),
        }
    }
}

/// The process block of a config file.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessConfig {
    /// The working directory, overridden by `--dir`.
    #[serde(default = "default_workdir")]
    pub workdir: PathBuf,
    /// The timeout in seconds, overridden by `--timeout`.
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u64,
}

impl Default for ProcessConfig {
    fn default() -> Self {
        Self {
            workdir: default_workdir(),
            timeout_seconds: default_timeout(),
        }
    }
}

/// The violations block of a config file.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViolationsConfig {
    /// How a violation is reported.
    #[serde(default)]
    pub on: ViolationAction,
}

/// What to do when the sandbox reports a violation.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ViolationAction {
    /// Report the violation and continue.
    #[default]
    Warn,
    /// Treat the violation as a failure.
    Error,
}

/// The Linux block of a config file.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxConfig {
    /// A specific bubblewrap path, or the system one.
    #[serde(default)]
    pub bwrap_path: Option<PathBuf>,
    /// Whether nested user namespaces are allowed.
    #[serde(default)]
    pub allow_nested_user_namespaces: bool,
    /// Whether the Landlock layer is applied.
    #[serde(default = "default_true")]
    pub landlock: bool,
}

impl Default for LinuxConfig {
    fn default() -> Self {
        Self {
            bwrap_path: None,
            allow_nested_user_namespaces: false,
            landlock: true,
        }
    }
}

/// The macOS block of a config file.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MacosConfig {
    /// Whether Apple events are allowed.
    #[serde(default)]
    pub allow_apple_events: bool,
    /// Mach service names the sandbox may look up.
    #[serde(default)]
    pub allow_mach_lookup: Vec<String>,
}

/// The Windows block of a config file.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsConfig {
    /// The tier to use. Consulted under `auto`; never overrides an explicit
    /// backend.
    #[serde(default)]
    pub tier: WindowsTier,
    /// The proxy port range the setup installed the fence for.
    #[serde(default = "default_proxy_range")]
    pub proxy_port_range: [u16; 2],
    /// The local account the elevated tier provisions and logs on as.
    #[serde(default = "default_sandbox_account")]
    pub account: String,
    /// Load the sandbox account's profile for the elevated launch.
    ///
    /// Off by default so the launch neither creates nor loads a profile
    /// directory.
    #[serde(default)]
    pub logon_with_profile: bool,
}

impl Default for WindowsConfig {
    fn default() -> Self {
        Self {
            tier: WindowsTier::default(),
            proxy_port_range: default_proxy_range(),
            account: default_sandbox_account(),
            logon_with_profile: false,
        }
    }
}

impl WindowsConfig {
    /// The proxy port range as a pair.
    #[must_use]
    pub fn proxy_range(&self) -> (u16, u16) {
        (self.proxy_port_range[0], self.proxy_port_range[1])
    }
}

/// The default sandbox account name.
fn default_sandbox_account() -> String {
    "mkbox-sandbox".to_owned()
}

/// The Windows tier a config asks for.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WindowsTier {
    /// Let availability decide.
    #[default]
    Auto,
    /// The provisioned account with the WFP fence.
    Elevated,
    /// The provisioned account without a fence.
    Restricted,
}

/// One named profile.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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

const fn default_true() -> bool {
    true
}

fn default_workdir() -> PathBuf {
    PathBuf::from(".")
}

const fn default_timeout() -> u64 {
    300
}

const fn default_proxy_range() -> [u16; 2] {
    [60080, 60089]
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

#[cfg(feature = "schema")]
mod schema {
    use super::{DomainRule, IpCidr, PathEntry};
    use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};

    impl JsonSchema for PathEntry {
        fn schema_name() -> std::borrow::Cow<'static, str> {
            "PathEntry".into()
        }

        fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
            json_schema!({
                "description": "A path, a glob pattern, or the literal \"all\".",
                "type": "string"
            })
        }
    }

    impl JsonSchema for DomainRule {
        fn schema_name() -> std::borrow::Cow<'static, str> {
            "DomainRule".into()
        }

        fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
            json_schema!({
                "description": "A host name, wildcard, or bracketed IP with an optional port.",
                "type": "string"
            })
        }
    }

    impl JsonSchema for IpCidr {
        fn schema_name() -> std::borrow::Cow<'static, str> {
            "IpCidr".into()
        }

        fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
            json_schema!({
                "description": "An IP address range in CIDR notation.",
                "type": "string"
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use schemars::schema_for;

        use crate::Config;

        #[test]
        fn the_committed_schema_matches_the_config() {
            let generated = serde_json::to_value(schema_for!(Config)).expect("serialize");
            let committed: serde_json::Value =
                serde_json::from_str(include_str!("../../../schemas/mkbox.config.schema.json"))
                    .expect("read schema");
            assert_eq!(generated, committed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BackendName, CONFIG_VERSION, Config, ViolationAction, WindowsTier};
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
    fn the_optional_blocks_parse() {
        let config = parse(
            r#"{
                "version": 1,
                "environment": { "inherit": false, "set": { "A": "1" }, "unset": ["B"] },
                "process": { "workdir": "/tmp", "timeout_seconds": 5 },
                "violations": { "on": "error" },
                "linux": { "landlock": false },
                "macos": { "allow_apple_events": true },
                "windows": { "tier": "restricted", "proxy_port_range": [60080, 60089] }
            }"#,
        );
        assert!(!config.environment.inherit);
        assert_eq!(config.environment.set.get("A"), Some(&"1".to_owned()));
        assert_eq!(config.environment.unset, vec!["B".to_owned()]);
        assert_eq!(config.process.workdir, PathBuf::from("/tmp"));
        assert_eq!(config.process.timeout_seconds, 5);
        assert_eq!(config.violations.on, ViolationAction::Error);
        assert!(!config.linux.landlock);
        assert!(config.macos.allow_apple_events);
        assert_eq!(config.windows.tier, WindowsTier::Restricted);
        assert_eq!(config.windows.proxy_range(), (60080, 60089));
    }

    #[test]
    fn an_empty_config_fills_in_the_defaults() {
        let config = parse(r#"{"version": 1}"#);
        assert!(config.environment.inherit);
        assert_eq!(config.process.timeout_seconds, 300);
        assert_eq!(config.violations.on, ViolationAction::Warn);
        assert!(config.linux.landlock);
        assert_eq!(config.windows.tier, WindowsTier::Auto);
    }

    #[test]
    fn backend_options_follow_the_platform_blocks() {
        let config = parse(
            r#"{
                "version": 1,
                "linux": { "bwrap_path": "/opt/bwrap" },
                "macos": { "allow_mach_lookup": ["com.apple.system.logger"] },
                "windows": { "proxy_port_range": [60090, 60100] }
            }"#,
        );
        let options = config.backend_options();
        assert_eq!(options.linux.bwrap_path, Some(PathBuf::from("/opt/bwrap")));
        assert_eq!(
            options.macos.allow_mach_lookup,
            vec!["com.apple.system.logger".to_owned()]
        );
        assert_eq!(options.windows.proxy_port_range, (60090, 60100));
    }

    #[test]
    fn windows_account_and_profile_options_round_trip() {
        let config = parse(
            r#"{
                "version": 1,
                "windows": { "account": "custom-sandbox", "logon_with_profile": true }
            }"#,
        );
        assert_eq!(config.windows.account, "custom-sandbox");
        assert!(config.windows.logon_with_profile);
        assert!(config.backend_options().windows.logon_with_profile);

        let default = parse(r#"{"version": 1}"#);
        assert_eq!(default.windows.account, "mkbox-sandbox");
        assert!(!default.windows.logon_with_profile);
    }

    #[test]
    fn backend_names_map_to_selections() {
        assert_eq!(
            parse(r#"{"version": 1, "backend": "auto"}"#).selection(),
            Selection::Auto
        );
        assert_eq!(
            parse(r#"{"version": 1, "backend": "bwrap"}"#).selection(),
            Selection::Bwrap
        );
        assert_eq!(
            parse(r#"{"version": 1, "backend": "seatbelt"}"#).selection(),
            Selection::Seatbelt
        );
        assert_eq!(
            parse(r#"{"version": 1, "backend": "psec"}"#).selection(),
            Selection::Psec
        );
        assert_eq!(
            parse(r#"{"version": 1, "backend": "elevated"}"#).selection(),
            Selection::Elevated
        );
        assert_eq!(
            parse(r#"{"version": 1, "backend": "restricted"}"#).selection(),
            Selection::Restricted
        );
    }
}
