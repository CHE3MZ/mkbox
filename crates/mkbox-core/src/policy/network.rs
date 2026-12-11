//! Network access rules for a sandbox policy.

use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;

use crate::error::{Result, SandboxError};

/// One entry in a network allow or deny list.
///
/// A rule names a host and, optionally, a destination port. The host may be an
/// exact name, a `*.` wildcard that matches any name below a suffix, a single
/// `*` that matches every host, or a bracketed IP literal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainRule {
    host: DomainHost,
    port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DomainHost {
    /// `*`, which matches every host.
    Any,
    /// An exact host name, stored in lower case.
    Exact(String),
    /// `*.suffix`, which matches any name one or more labels below the suffix.
    Wildcard(String),
    /// A bracketed IP literal.
    Ip(IpAddr),
}

impl DomainRule {
    /// Test whether this rule covers `host` on `port`.
    ///
    /// A rule without a port covers every port. A wildcard covers names one or
    /// more labels below its suffix, so `*.example.com` covers `api.example.com`
    /// but not `example.com`.
    #[must_use]
    pub fn matches(&self, host: &str, port: u16) -> bool {
        if self.port.is_some_and(|allowed| allowed != port) {
            return false;
        }
        match &self.host {
            DomainHost::Any => true,
            DomainHost::Exact(name) => host.eq_ignore_ascii_case(name),
            DomainHost::Wildcard(suffix) => is_below_suffix(host, suffix),
            DomainHost::Ip(address) => host
                .parse::<IpAddr>()
                .is_ok_and(|parsed| parsed == *address),
        }
    }

    /// The restricted port, or `None` when every port is covered.
    #[must_use]
    pub fn port(&self) -> Option<u16> {
        self.port
    }
}

impl FromStr for DomainRule {
    type Err = SandboxError;

    fn from_str(value: &str) -> Result<Self> {
        if value.is_empty() {
            return Err(invalid(value, "a network rule must not be empty"));
        }

        let (host, port) = if value.starts_with('[') {
            parse_bracketed(value)?
        } else {
            parse_plain(value)?
        };

        Ok(Self { host, port })
    }
}

impl fmt::Display for DomainRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            DomainHost::Any => f.write_str("*")?,
            DomainHost::Exact(name) => f.write_str(name)?,
            DomainHost::Wildcard(suffix) => write!(f, "*.{suffix}")?,
            DomainHost::Ip(address) => write!(f, "[{address}]")?,
        }
        if let Some(port) = self.port {
            write!(f, ":{port}")?;
        }
        Ok(())
    }
}

/// Network access rules.
///
/// Egress is denied by default. A connection is allowed only when it matches
/// [`allowed_domains`](Self::allowed_domains) and does not match
/// [`denied_domains`](Self::denied_domains), which is checked first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkPolicy {
    /// Hosts the sandbox may reach.
    pub allowed_domains: Vec<DomainRule>,
    /// Hosts the sandbox may not reach, checked before the allow list.
    pub denied_domains: Vec<DomainRule>,
    /// Whether the sandbox may bind and connect to local ports directly.
    pub allow_local_binding: bool,
    /// Unix socket paths the sandbox may use on platforms that can filter them.
    pub allow_unix_sockets: Vec<PathBuf>,
    /// Extra address ranges an allowed hostname must not resolve to.
    pub deny_resolved_addresses: Vec<IpCidr>,
}

impl NetworkPolicy {
    /// Check that every entry is well formed.
    ///
    /// Domain rules are validated when they are parsed, so this checks the
    /// remaining fields.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::InvalidPolicy`] when a Unix socket path is empty.
    pub fn validate(&self) -> Result<()> {
        for socket in &self.allow_unix_sockets {
            if socket.as_os_str().is_empty() {
                return Err(SandboxError::InvalidPolicy(
                    "a Unix socket path must not be empty".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

fn parse_bracketed(value: &str) -> Result<(DomainHost, Option<u16>)> {
    let end = value
        .find(']')
        .ok_or_else(|| invalid(value, "an IP literal must be closed with ]"))?;
    let inner = &value[1..end];
    let address = inner
        .parse::<IpAddr>()
        .map_err(|_| invalid(value, "the text between brackets is not an IP address"))?;

    let rest = &value[end + 1..];
    let port = parse_port_suffix(rest, value)?;
    Ok((DomainHost::Ip(address), port))
}

fn parse_plain(value: &str) -> Result<(DomainHost, Option<u16>)> {
    let colon_count = value.matches(':').count();
    if colon_count > 1 {
        return Err(invalid(
            value,
            "an IPv6 literal must be wrapped in brackets, like [::1]",
        ));
    }

    let (host, port) = match value.split_once(':') {
        Some((host, port)) => (host, Some(parse_port(port, value)?)),
        None => (value, None),
    };

    Ok((parse_host(host, value)?, port))
}

fn parse_host(host: &str, value: &str) -> Result<DomainHost> {
    if host == "*" {
        return Ok(DomainHost::Any);
    }
    if let Some(suffix) = host.strip_prefix("*.") {
        validate_hostname(suffix, value)?;
        return Ok(DomainHost::Wildcard(suffix.to_ascii_lowercase()));
    }
    validate_hostname(host, value)?;
    Ok(DomainHost::Exact(host.to_ascii_lowercase()))
}

fn validate_hostname(name: &str, value: &str) -> Result<()> {
    if name.is_empty() {
        return Err(invalid(value, "a host must not be empty"));
    }
    if name.starts_with('.') || name.ends_with('.') {
        return Err(invalid(value, "a host must not start or end with a dot"));
    }
    if name.contains("..") {
        return Err(invalid(value, "a host must not contain empty labels"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
    {
        return Err(invalid(
            value,
            "a host may only contain letters, digits, dashes, dots and underscores",
        ));
    }
    Ok(())
}

fn parse_port_suffix(rest: &str, value: &str) -> Result<Option<u16>> {
    if rest.is_empty() {
        return Ok(None);
    }
    let port = rest
        .strip_prefix(':')
        .ok_or_else(|| invalid(value, "expected :port after the IP literal"))?;
    Ok(Some(parse_port(port, value)?))
}

fn parse_port(port: &str, value: &str) -> Result<u16> {
    if port.is_empty() {
        return Err(invalid(value, "a port must not be empty"));
    }
    port.parse::<u16>()
        .map_err(|_| invalid(value, "a port must be a number from 0 to 65535"))
}

fn is_below_suffix(host: &str, suffix: &str) -> bool {
    let host = host.to_ascii_lowercase();
    if host.len() <= suffix.len() + 1 || !host.ends_with(suffix) {
        return false;
    }
    host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
}

fn invalid(value: &str, reason: &str) -> SandboxError {
    SandboxError::InvalidPolicy(format!("network rule \"{value}\": {reason}"))
}

/// An IP address range in CIDR notation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpCidr {
    address: IpAddr,
    prefix: u8,
}

impl IpCidr {
    /// Build a range from an address and a prefix length.
    #[must_use]
    pub fn new(address: IpAddr, prefix: u8) -> Option<Self> {
        let bits = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        (prefix <= bits).then_some(Self { address, prefix })
    }

    /// Whether `address` falls inside this range.
    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.address, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(self.prefix))
                };
                (u32::from(network) & mask) == (u32::from(address) & mask)
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u128::from(self.prefix))
                };
                (u128::from(network) & mask) == (u128::from(address) & mask)
            }
            _ => false,
        }
    }
}

impl FromStr for IpCidr {
    type Err = SandboxError;

    fn from_str(value: &str) -> Result<Self> {
        let (address, prefix) = match value.split_once('/') {
            Some((address, prefix)) => (
                address,
                Some(
                    prefix
                        .parse::<u8>()
                        .map_err(|_| invalid(value, "a CIDR prefix must be a number"))?,
                ),
            ),
            None => (value, None),
        };
        let address = address
            .parse::<IpAddr>()
            .map_err(|_| invalid(value, "the address before the prefix is not an IP address"))?;
        let bits = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix = prefix.unwrap_or(bits);
        Self::new(address, prefix)
            .ok_or_else(|| invalid(value, "the CIDR prefix is larger than the address size"))
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::{DomainRule, IpCidr, NetworkPolicy};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::PathBuf;

    fn rule(value: &str) -> DomainRule {
        value.parse().expect("rule should parse")
    }

    #[test]
    fn exact_host_matches_only_itself() {
        let domain = rule("github.com");
        assert!(domain.matches("github.com", 443));
        assert!(domain.matches("GitHub.com", 443));
        assert!(!domain.matches("api.github.com", 443));
    }

    #[test]
    fn wildcard_matches_names_below_the_suffix() {
        let domain = rule("*.github.com");
        assert!(domain.matches("api.github.com", 443));
        assert!(domain.matches("a.b.github.com", 443));
        assert!(!domain.matches("github.com", 443));
        assert!(!domain.matches("evilgithub.com", 443));
    }

    #[test]
    fn a_port_restricts_the_rule() {
        let domain = rule("*.github.com:8443");
        assert!(domain.matches("api.github.com", 8443));
        assert!(!domain.matches("api.github.com", 443));
    }

    #[test]
    fn bare_star_matches_every_host_and_port() {
        let domain = rule("*");
        assert!(domain.matches("anything.example", 1));
        assert!(domain.matches("anything.example", 65535));
    }

    #[test]
    fn star_with_a_port_matches_every_host_on_that_port() {
        let domain = rule("*:22");
        assert!(domain.matches("example.com", 22));
        assert!(!domain.matches("example.com", 80));
        assert_eq!(domain.port(), Some(22));
    }

    #[test]
    fn bracketed_ipv6_is_parsed_and_matched() {
        let domain = rule("[2001:db8::1]:443");
        assert!(domain.matches("2001:db8::1", 443));
        assert!(!domain.matches("2001:db8::1", 80));
    }

    #[test]
    fn unbracketed_ipv6_is_rejected() {
        assert!("2001:db8::1".parse::<DomainRule>().is_err());
    }

    #[test]
    fn display_round_trips_canonical_rules() {
        for value in [
            "github.com",
            "*.github.com:443",
            "*",
            "*:22",
            "[2001:db8::1]:443",
        ] {
            assert_eq!(rule(value).to_string(), value);
        }
    }

    #[test]
    fn malformed_rules_are_rejected() {
        for value in [
            "",
            " github.com",
            "example..com",
            ".example.com",
            "example.com.",
            "*example.com",
            "*.example.com:",
            "example.com:70000",
            "[::1",
            "[]",
            "[example.com]",
            "exa mple.com",
        ] {
            assert!(
                value.parse::<DomainRule>().is_err(),
                "expected {value:?} to fail"
            );
        }
    }

    #[test]
    fn default_policy_validates() {
        let policy = NetworkPolicy::default();
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn an_empty_unix_socket_path_is_rejected() {
        let policy = NetworkPolicy {
            allow_unix_sockets: vec![PathBuf::new()],
            ..NetworkPolicy::default()
        };
        assert!(policy.validate().is_err());
    }

    #[test]
    fn an_ipv4_cidr_matches_only_its_family_and_range() {
        let range: IpCidr = "10.0.0.0/8".parse().expect("cidr");
        assert!(range.contains(IpAddr::V4(Ipv4Addr::new(10, 255, 255, 255))));
        assert!(!range.contains(IpAddr::V4(Ipv4Addr::new(11, 0, 0, 1))));
        assert!(!range.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert_eq!(range.to_string(), "10.0.0.0/8");
    }

    #[test]
    fn an_ipv6_cidr_matches_only_its_family_and_range() {
        let range: IpCidr = "2001:db8::/32".parse().expect("cidr");
        assert!(range.contains("2001:db8::1".parse::<IpAddr>().expect("addr")));
        assert!(!range.contains("2001:db9::1".parse::<IpAddr>().expect("addr")));
    }

    #[test]
    fn a_zero_prefix_matches_the_whole_family() {
        let range: IpCidr = "0.0.0.0/0".parse().expect("cidr");
        assert!(range.contains(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!range.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn a_bare_address_is_a_host_route() {
        let range: IpCidr = "192.168.1.5".parse().expect("cidr");
        assert!(range.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5))));
        assert!(!range.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 6))));
    }

    #[test]
    fn bad_cidrs_are_rejected() {
        for value in ["10.0.0.0/33", "not-an-ip", "10.0.0.0/x", "2001:db8::/129"] {
            assert!(
                value.parse::<IpCidr>().is_err(),
                "expected {value:?} to fail"
            );
        }
    }

    #[test]
    fn cidr_new_rejects_an_oversized_prefix() {
        assert!(IpCidr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 33).is_none());
        assert!(IpCidr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32).is_some());
        assert!(IpCidr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 128).is_some());
    }
}
