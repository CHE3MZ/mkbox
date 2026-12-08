//! Network policy enforcement for mkbox.
//!
//! This crate turns a [`NetworkPolicy`] into enforcement: a proxy that checks
//! the allow and deny lists per connection, and an address guard that refuses
//! an allowed name which resolves to a denied address. Plain HTTP requests are
//! refused for now; HTTPS through a `CONNECT` tunnel is enforced.

use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv6Addr, Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::thread;

use mkbox_core::NetworkPolicy;

/// Why a connection was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    /// A deny rule matched the destination.
    Denied,
    /// No allow rule matched the destination.
    NotAllowed,
}

/// The result of checking a destination against the policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The destination may be reached.
    Allow,
    /// The destination is refused.
    Deny(DenyReason),
}

/// A network policy with the address guard built from it.
#[derive(Debug, Clone)]
pub struct ProxyPolicy {
    network: NetworkPolicy,
    allow_loopback: bool,
}

impl ProxyPolicy {
    /// Build the policy from a [`NetworkPolicy`].
    #[must_use]
    pub fn new(network: NetworkPolicy) -> Self {
        Self {
            allow_loopback: network.allow_local_binding,
            network,
        }
    }

    /// Decide whether `host` on `port` may be reached.
    ///
    /// The deny list is checked first, then the allow list, and anything else
    /// is refused.
    #[must_use]
    pub fn decide(&self, host: &str, port: u16) -> Decision {
        if self
            .network
            .denied_domains
            .iter()
            .any(|rule| rule.matches(host, port))
        {
            return Decision::Deny(DenyReason::Denied);
        }
        if self
            .network
            .allowed_domains
            .iter()
            .any(|rule| rule.matches(host, port))
        {
            return Decision::Allow;
        }
        Decision::Deny(DenyReason::NotAllowed)
    }

    /// Whether the sandbox may dial `address`.
    ///
    /// Loopback, unspecified, link-local, multicast, and broadcast addresses
    /// are refused unless local binding is allowed.
    #[must_use]
    pub fn allows_address(&self, address: IpAddr) -> bool {
        match address {
            IpAddr::V4(v4) => {
                if !self.allow_loopback && v4.is_loopback() {
                    return false;
                }
                !(v4.is_unspecified()
                    || v4.is_link_local()
                    || v4.is_multicast()
                    || v4.is_broadcast())
            }
            IpAddr::V6(v6) => {
                if !self.allow_loopback && v6.is_loopback() {
                    return false;
                }
                !(v6.is_unspecified() || v6.is_multicast() || is_ipv6_link_local(v6))
            }
        }
    }

    fn connect(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        let mut last_error = None;
        for address in (host, port).to_socket_addrs()? {
            if !self.allows_address(address.ip()) {
                continue;
            }
            match TcpStream::connect(address) {
                Ok(stream) => return Ok(stream),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, "no allowed address")
        }))
    }
}

fn is_ipv6_link_local(address: Ipv6Addr) -> bool {
    (address.segments()[0] & 0xffc0) == 0xfe80
}

/// A proxy that enforces a [`ProxyPolicy`] on every `CONNECT` tunnel.
#[derive(Debug, Clone)]
pub struct HttpProxy {
    policy: Arc<ProxyPolicy>,
}

impl HttpProxy {
    /// Build a proxy from a policy.
    #[must_use]
    pub fn new(policy: ProxyPolicy) -> Self {
        Self {
            policy: Arc::new(policy),
        }
    }

    /// Serve connections from `listener` until it stops accepting.
    ///
    /// # Errors
    ///
    /// Returns the IO error from accepting a connection.
    pub fn serve(&self, listener: &TcpListener) -> io::Result<()> {
        for stream in listener.incoming() {
            let stream = stream?;
            let policy = Arc::clone(&self.policy);
            thread::spawn(move || {
                let _ = handle(stream, &policy);
            });
        }
        Ok(())
    }
}

fn handle(mut client: TcpStream, policy: &ProxyPolicy) -> io::Result<()> {
    let mut reader = BufReader::new(client.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 || header == "\r\n" || header == "\n" {
            break;
        }
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    if !method.eq_ignore_ascii_case("CONNECT") {
        return respond(&mut client, "405 Method Not Allowed");
    }

    let (host, port) = split_host_port(target);
    if !matches!(policy.decide(host, port), Decision::Allow) {
        return respond(&mut client, "403 Forbidden");
    }
    let Ok(mut upstream) = policy.connect(host, port) else {
        return respond(&mut client, "502 Bad Gateway");
    };

    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    let mut upstream_reader = upstream.try_clone()?;
    let mut client_writer = client;
    let upload = thread::spawn(move || {
        let _ = io::copy(&mut reader, &mut upstream);
        let _ = upstream.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut upstream_reader, &mut client_writer);
    let _ = upload.join();
    Ok(())
}

fn split_host_port(target: &str) -> (&str, u16) {
    if let Some(rest) = target.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        let host = &rest[..end];
        let port = rest[end + 1..]
            .strip_prefix(':')
            .and_then(|port| port.parse().ok())
            .unwrap_or(443);
        return (host, port);
    }
    match target.rsplit_once(':') {
        Some((host, port)) => match port.parse() {
            Ok(port) => (host, port),
            Err(_) => (target, 443),
        },
        None => (target, 443),
    }
}

fn respond(client: &mut TcpStream, status: &str) -> io::Result<()> {
    write!(
        client,
        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
}

#[cfg(test)]
mod tests {
    use super::{Decision, DenyReason, HttpProxy, ProxyPolicy};
    use mkbox_core::{DomainRule, NetworkPolicy};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread;
    use std::time::Duration;

    fn rule(value: &str) -> DomainRule {
        value.parse().expect("rule should parse")
    }

    fn policy(allowed: &[&str], denied: &[&str], local: bool) -> ProxyPolicy {
        ProxyPolicy::new(NetworkPolicy {
            allowed_domains: allowed.iter().map(|value| rule(value)).collect(),
            denied_domains: denied.iter().map(|value| rule(value)).collect(),
            allow_local_binding: local,
            allow_unix_sockets: Vec::new(),
        })
    }

    fn read_line(stream: &mut TcpStream) -> String {
        let mut line = String::new();
        let mut byte = [0u8; 1];
        while stream.read(&mut byte).is_ok_and(|read| read == 1) {
            line.push(byte[0] as char);
            if byte[0] == b'\n' {
                break;
            }
        }
        line
    }

    fn connect_to(proxy: ProxyPolicy, target: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
        let address = listener.local_addr().expect("proxy address");
        let proxy = HttpProxy::new(proxy);
        thread::spawn(move || {
            let _ = proxy.serve(&listener);
        });

        let mut client = TcpStream::connect(address).expect("connect to proxy");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        write!(
            client,
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
        )
        .expect("write request");
        read_line(&mut client)
    }

    #[test]
    fn a_deny_rule_wins_over_an_allow_rule() {
        let policy = policy(&["example.com"], &["example.com"], false);
        assert_eq!(
            policy.decide("example.com", 443),
            Decision::Deny(DenyReason::Denied)
        );
    }

    #[test]
    fn an_allowed_domain_is_allowed() {
        let policy = policy(&["example.com"], &[], false);
        assert_eq!(policy.decide("example.com", 443), Decision::Allow);
    }

    #[test]
    fn an_unknown_domain_is_not_allowed() {
        let policy = policy(&["example.com"], &[], false);
        assert_eq!(
            policy.decide("other.example", 443),
            Decision::Deny(DenyReason::NotAllowed)
        );
    }

    #[test]
    fn a_port_restriction_is_honoured() {
        let policy = policy(&["example.com:443"], &[], false);
        assert_eq!(policy.decide("example.com", 443), Decision::Allow);
        assert_eq!(
            policy.decide("example.com", 80),
            Decision::Deny(DenyReason::NotAllowed)
        );
    }

    #[test]
    fn loopback_is_denied_unless_local_binding_is_allowed() {
        let strict = policy(&[], &[], false);
        assert!(!strict.allows_address("127.0.0.1".parse().expect("loopback")));
        let relaxed = policy(&[], &[], true);
        assert!(relaxed.allows_address("127.0.0.1".parse().expect("loopback")));
    }

    #[test]
    fn link_local_and_unspecified_are_denied() {
        let policy = policy(&[], &[], true);
        let v4_link_local = "169.254.1.1".parse().expect("v4 link local");
        let v6_link_local = "fe80::1".parse().expect("v6 link local");
        let unspecified = "0.0.0.0".parse().expect("unspecified");
        let public = "8.8.8.8".parse().expect("public");
        assert!(!policy.allows_address(v4_link_local));
        assert!(!policy.allows_address(v6_link_local));
        assert!(!policy.allows_address(unspecified));
        assert!(policy.allows_address(public));
    }

    #[test]
    fn a_denied_host_is_forbidden() {
        let status = connect_to(policy(&[], &[], true), "127.0.0.1:9");
        assert!(status.contains("403"), "status: {status}");
    }

    #[test]
    fn an_allowed_name_that_resolves_to_loopback_is_refused() {
        let status = connect_to(policy(&["localhost"], &[], false), "localhost:9");
        assert!(status.contains("502"), "status: {status}");
    }

    #[test]
    fn an_allowed_tunnel_passes_data_through() {
        let echo = TcpListener::bind("127.0.0.1:0").expect("bind echo");
        let echo_port = echo.local_addr().expect("echo address").port();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = echo.accept() {
                let mut buffer = [0u8; 4];
                while stream.read_exact(&mut buffer).is_ok() {
                    if stream.write_all(&buffer).is_err() {
                        break;
                    }
                }
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
        let address = listener.local_addr().expect("proxy address");
        let proxy = HttpProxy::new(policy(&["127.0.0.1"], &[], true));
        thread::spawn(move || {
            let _ = proxy.serve(&listener);
        });

        let mut client = TcpStream::connect(address).expect("connect to proxy");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        write!(
            client,
            "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        )
        .expect("write request");
        let status = read_line(&mut client);
        assert!(status.contains("200"), "status: {status}");
        let _blank = read_line(&mut client);

        client.write_all(b"ping").expect("write tunnel data");
        let mut echoed = [0u8; 4];
        client.read_exact(&mut echoed).expect("read tunnel data");
        assert_eq!(&echoed, b"ping");
    }
}
