//! Network policy enforcement for mkbox.

#![warn(missing_docs)]
//!
//! This crate turns a [`NetworkPolicy`] into enforcement. One listener serves
//! both an HTTP proxy (`CONNECT` tunnels and plain absolute-form requests) and
//! a SOCKS5 `CONNECT` front-end, checks the allow and deny lists on every
//! connection, and refuses an allowed name that resolves to a denied address.

use std::io::{self, BufRead, BufReader, Read, Write};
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

/// A host-provided decision for a destination no static rule covers.
///
/// The host answers per request, which is what an interactive approval asks.
/// Returning [`Decision::Allow`] opens the connection.
pub type Decider = Arc<dyn Fn(&str, u16) -> Decision + Send + Sync>;

/// A host callback told about every refused destination.
///
/// The host can tag the event with the command it belongs to, which is how a
/// violation maps back to a specific call.
pub type ViolationSink = Arc<dyn Fn(&str, u16, DenyReason) + Send + Sync>;

/// A network policy with the address guard built from it.
#[derive(Clone)]
pub struct ProxyPolicy {
    network: NetworkPolicy,
    allow_loopback: bool,
    decider: Option<Decider>,
    violations: Option<ViolationSink>,
}

impl std::fmt::Debug for ProxyPolicy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProxyPolicy")
            .field("network", &self.network)
            .field("allow_loopback", &self.allow_loopback)
            .field("has_decider", &self.decider.is_some())
            .field("has_violations", &self.violations.is_some())
            .finish()
    }
}

impl ProxyPolicy {
    /// Build the policy from a [`NetworkPolicy`].
    #[must_use]
    pub fn new(network: NetworkPolicy) -> Self {
        Self {
            allow_loopback: network.allow_local_binding,
            network,
            decider: None,
            violations: None,
        }
    }

    /// Attach a decider asked about destinations no static rule allows or
    /// denies.
    #[must_use]
    pub fn with_decider(mut self, decider: Decider) -> Self {
        self.decider = Some(decider);
        self
    }

    /// Attach a sink told about every refused destination.
    #[must_use]
    pub fn with_violations(mut self, sink: ViolationSink) -> Self {
        self.violations = Some(sink);
        self
    }

    /// Decide whether `host` on `port` may be reached.
    ///
    /// The deny list is checked first, then the allow list. Anything left is
    /// offered to the decider, and refused when there is none. A refusal is
    /// reported to the violation sink.
    #[must_use]
    pub fn decide(&self, host: &str, port: u16) -> Decision {
        let decision = self.classify(host, port);
        if let Decision::Deny(reason) = decision
            && let Some(sink) = &self.violations
        {
            sink(host, port, reason);
        }
        decision
    }

    fn classify(&self, host: &str, port: u16) -> Decision {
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
        match &self.decider {
            Some(decider) => decider(host, port),
            None => Decision::Deny(DenyReason::NotAllowed),
        }
    }

    /// Whether the sandbox may dial `address`.
    ///
    /// Ranges in `deny_resolved_addresses` are refused, as are loopback,
    /// unspecified, link-local, multicast, and broadcast addresses unless
    /// local binding is allowed.
    #[must_use]
    pub fn allows_address(&self, address: IpAddr) -> bool {
        if self
            .network
            .deny_resolved_addresses
            .iter()
            .any(|range| range.contains(address))
        {
            return false;
        }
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

/// A proxy that enforces a [`ProxyPolicy`] on HTTP and SOCKS5 connections.
#[derive(Debug, Clone)]
pub struct Proxy {
    policy: Arc<ProxyPolicy>,
}

impl Proxy {
    /// Build a proxy from a policy.
    #[must_use]
    pub fn new(policy: ProxyPolicy) -> Self {
        Self {
            policy: Arc::new(policy),
        }
    }

    /// Bind a loopback listener and serve in a background thread.
    ///
    /// Returns the bound port. The background thread runs until the process
    /// exits.
    ///
    /// # Errors
    ///
    /// Returns the IO error from binding the listener.
    pub fn spawn_loopback(policy: ProxyPolicy) -> io::Result<u16> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let port = listener.local_addr()?.port();
        let proxy = Self::new(policy);
        thread::spawn(move || {
            let _ = proxy.serve(&listener);
        });
        Ok(port)
    }

    /// Bind a loopback listener on the first free port in `range` and serve in
    /// a background thread.
    ///
    /// Returns the bound port. The background thread runs until the process
    /// exits.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] for a reversed range,
    /// [`io::ErrorKind::AddrInUse`] when every port is taken, and the IO error
    /// from binding a listener.
    pub fn spawn_in_range(policy: ProxyPolicy, range: (u16, u16)) -> io::Result<u16> {
        if range.0 > range.1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the proxy port range is reversed",
            ));
        }
        for port in range.0..=range.1 {
            match TcpListener::bind(("127.0.0.1", port)) {
                Ok(listener) => {
                    let bound = listener.local_addr()?.port();
                    let proxy = Self::new(policy);
                    thread::spawn(move || {
                        let _ = proxy.serve(&listener);
                    });
                    return Ok(bound);
                }
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => {}
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "no free port in the proxy range",
        ))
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

fn handle(client: TcpStream, policy: &ProxyPolicy) -> io::Result<()> {
    let mut reader = BufReader::new(client.try_clone()?);
    let first = match reader.fill_buf()?.first() {
        Some(byte) => *byte,
        None => return Ok(()),
    };
    if first == 0x05 {
        handle_socks(client, reader, policy)
    } else {
        handle_http(client, reader, policy)
    }
}

fn handle_http(
    mut client: TcpStream,
    mut reader: BufReader<TcpStream>,
    policy: &ProxyPolicy,
) -> io::Result<()> {
    let Some((request_line, headers)) = read_headers(&mut reader)? else {
        return Ok(());
    };
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(target, 443);
        if !matches!(policy.decide(host, port), Decision::Allow) {
            return respond(&mut client, "403 Forbidden");
        }
        let Ok(upstream) = policy.connect(host, port) else {
            return respond(&mut client, "502 Bad Gateway");
        };
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        return tunnel(reader, client, upstream);
    }

    let Some((host, port, path)) = parse_absolute_form(target) else {
        return respond(&mut client, "400 Bad Request");
    };
    if !matches!(policy.decide(host, port), Decision::Allow) {
        return respond(&mut client, "403 Forbidden");
    }
    let Ok(mut upstream) = policy.connect(host, port) else {
        return respond(&mut client, "502 Bad Gateway");
    };

    let mut preamble = format!("{method} {path} {version}\r\n");
    for header in &headers {
        if is_proxy_header(header) {
            continue;
        }
        preamble.push_str(header);
        preamble.push_str("\r\n");
    }
    preamble.push_str("\r\n");
    upstream.write_all(preamble.as_bytes())?;
    tunnel(reader, client, upstream)
}

fn handle_socks(
    mut client: TcpStream,
    mut reader: BufReader<TcpStream>,
    policy: &ProxyPolicy,
) -> io::Result<()> {
    let mut greeting = [0u8; 2];
    reader.read_exact(&mut greeting)?;
    if greeting[0] != 0x05 {
        return Ok(());
    }
    let mut methods = vec![0u8; greeting[1] as usize];
    reader.read_exact(&mut methods)?;
    client.write_all(&[0x05, 0x00])?;

    let mut request = [0u8; 4];
    reader.read_exact(&mut request)?;
    if request[0] != 0x05 || request[1] != 0x01 {
        client.write_all(&socks_reply(0x07))?;
        return Ok(());
    }
    let host = match request[3] {
        0x01 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets)?;
            IpAddr::from(octets).to_string()
        }
        0x04 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets)?;
            IpAddr::from(octets).to_string()
        }
        0x03 => {
            let mut length = [0u8; 1];
            reader.read_exact(&mut length)?;
            let mut name = vec![0u8; length[0] as usize];
            reader.read_exact(&mut name)?;
            String::from_utf8_lossy(&name).into_owned()
        }
        _ => {
            client.write_all(&socks_reply(0x08))?;
            return Ok(());
        }
    };
    let mut port = [0u8; 2];
    reader.read_exact(&mut port)?;
    let port = u16::from_be_bytes(port);

    if !matches!(policy.decide(&host, port), Decision::Allow) {
        client.write_all(&socks_reply(0x02))?;
        return Ok(());
    }
    let Ok(upstream) = policy.connect(&host, port) else {
        client.write_all(&socks_reply(0x05))?;
        return Ok(());
    };
    client.write_all(&socks_reply(0x00))?;
    tunnel(reader, client, upstream)
}

fn read_headers(reader: &mut BufReader<TcpStream>) -> io::Result<Option<(String, Vec<String>)>> {
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(None);
    }
    let mut headers = Vec::new();
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 {
            break;
        }
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        headers.push(header.to_owned());
    }
    Ok(Some((request_line.trim_end().to_owned(), headers)))
}

fn tunnel(
    mut reader: BufReader<TcpStream>,
    mut client: TcpStream,
    mut upstream: TcpStream,
) -> io::Result<()> {
    let mut upstream_reader = upstream.try_clone()?;
    let upload = thread::spawn(move || {
        let _ = io::copy(&mut reader, &mut upstream);
        let _ = upstream.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut upstream_reader, &mut client);
    let _ = upload.join();
    Ok(())
}

fn parse_absolute_form(target: &str) -> Option<(&str, u16, String)> {
    let rest = target.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let (host, port) = split_host_port(authority, 80);
    Some((host, port, path.to_owned()))
}

fn is_proxy_header(header: &str) -> bool {
    let name = header.split(':').next().unwrap_or_default().trim();
    name.eq_ignore_ascii_case("proxy-connection")
}

fn socks_reply(code: u8) -> [u8; 10] {
    [0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
}

fn split_host_port(target: &str, default_port: u16) -> (&str, u16) {
    if let Some(rest) = target.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        let host = &rest[..end];
        let port = rest[end + 1..]
            .strip_prefix(':')
            .and_then(|port| port.parse().ok())
            .unwrap_or(default_port);
        return (host, port);
    }
    match target.rsplit_once(':') {
        Some((host, port)) => match port.parse() {
            Ok(port) => (host, port),
            Err(_) => (target, default_port),
        },
        None => (target, default_port),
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
    use super::{Decision, DenyReason, Proxy, ProxyPolicy};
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
            deny_resolved_addresses: Vec::new(),
        })
    }

    #[test]
    fn a_decider_answers_for_unlisted_hosts() {
        let policy =
            policy(&[], &[], false).with_decider(std::sync::Arc::new(|host: &str, _port: u16| {
                if host == "approved.example" {
                    Decision::Allow
                } else {
                    Decision::Deny(DenyReason::NotAllowed)
                }
            }));
        assert_eq!(policy.decide("approved.example", 443), Decision::Allow);
        assert_eq!(
            policy.decide("other.example", 443),
            Decision::Deny(DenyReason::NotAllowed)
        );
    }

    #[test]
    fn a_refusal_is_reported_to_the_sink() {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorder = std::sync::Arc::clone(&seen);
        let policy = policy(&["allowed.example"], &[], false).with_violations(std::sync::Arc::new(
            move |host: &str, port: u16, reason| {
                recorder
                    .lock()
                    .expect("lock")
                    .push((host.to_owned(), port, reason));
            },
        ));
        assert_eq!(policy.decide("allowed.example", 443), Decision::Allow);
        assert_eq!(
            policy.decide("blocked.example", 80),
            Decision::Deny(DenyReason::NotAllowed)
        );
        let events = seen.lock().expect("lock");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, "blocked.example");
        assert_eq!(events[0].1, 80);
        assert_eq!(events[0].2, DenyReason::NotAllowed);
    }

    #[test]
    fn a_proxy_binds_inside_the_range() {
        let port =
            Proxy::spawn_in_range(policy(&["example.com"], &[], false), (0, 0)).expect("bind");
        assert!(port > 0);
    }

    #[test]
    fn a_reversed_proxy_range_is_rejected() {
        let error =
            Proxy::spawn_in_range(policy(&[], &[], false), (500, 400)).expect_err("reversed");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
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

    fn serve(policy: ProxyPolicy) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
        let address = listener.local_addr().expect("proxy address");
        let proxy = Proxy::new(policy);
        thread::spawn(move || {
            let _ = proxy.serve(&listener);
        });
        address
    }

    fn connect(proxy: ProxyPolicy, request: &str) -> String {
        let address = serve(proxy);
        let mut client = TcpStream::connect(address).expect("connect to proxy");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        client.write_all(request.as_bytes()).expect("write request");
        read_line(&mut client)
    }

    fn echo_server() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind echo");
        let port = listener.local_addr().expect("echo address").port();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0u8; 4];
                while stream.read_exact(&mut buffer).is_ok() {
                    if stream.write_all(&buffer).is_err() {
                        break;
                    }
                }
            }
        });
        port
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
        let status = connect(
            policy(&[], &[], true),
            "CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        );
        assert!(status.contains("403"), "status: {status}");
    }

    #[test]
    fn an_allowed_name_that_resolves_to_loopback_is_refused() {
        let status = connect(
            policy(&["localhost"], &[], false),
            "CONNECT localhost:9 HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert!(status.contains("502"), "status: {status}");
    }

    #[test]
    fn an_allowed_tunnel_passes_data_through() {
        let port = echo_server();
        let address = serve(policy(&["127.0.0.1"], &[], true));
        let mut client = TcpStream::connect(address).expect("connect to proxy");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        write!(
            client,
            "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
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

    #[test]
    fn a_plain_http_request_is_forwarded() {
        let upstream = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
        let port = upstream.local_addr().expect("upstream address").port();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = upstream.accept() {
                let mut buffer = [0u8; 1024];
                let _ = stream.read(&mut buffer);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                );
            }
        });

        let address = serve(policy(&["127.0.0.1"], &[], true));
        let mut client = TcpStream::connect(address).expect("connect to proxy");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        write!(
            client,
            "GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        )
        .expect("write request");
        let status = read_line(&mut client);
        assert!(status.contains("200"), "status: {status}");
    }

    #[test]
    fn a_socks5_tunnel_passes_data_through() {
        let port = echo_server();
        let address = serve(policy(&["127.0.0.1"], &[], true));
        let mut client = TcpStream::connect(address).expect("connect to proxy");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");

        client.write_all(&[0x05, 0x01, 0x00]).expect("greeting");
        let mut method = [0u8; 2];
        client.read_exact(&mut method).expect("method");
        assert_eq!(method, [0x05, 0x00]);

        let mut request = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        request.extend_from_slice(&port.to_be_bytes());
        client.write_all(&request).expect("request");
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).expect("reply");
        assert_eq!(reply[1], 0x00, "reply: {reply:?}");

        client.write_all(b"ping").expect("write");
        let mut echoed = [0u8; 4];
        client.read_exact(&mut echoed).expect("read");
        assert_eq!(&echoed, b"ping");
    }

    #[test]
    fn a_socks5_request_to_a_denied_host_is_refused() {
        let address = serve(policy(&[], &[], true));
        let mut client = TcpStream::connect(address).expect("connect to proxy");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");

        client.write_all(&[0x05, 0x01, 0x00]).expect("greeting");
        let mut method = [0u8; 2];
        client.read_exact(&mut method).expect("method");

        let mut request = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        request.extend_from_slice(&9u16.to_be_bytes());
        client.write_all(&request).expect("request");
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).expect("reply");
        assert_eq!(reply[1], 0x02, "reply: {reply:?}");
    }
}
