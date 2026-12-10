//! Session-scoped proxy reuse.

#![cfg(any(target_os = "linux", target_os = "macos", windows))]

use mkbox::{NetworkPolicy, Session};

#[test]
fn a_session_starts_a_proxy_for_allowed_domains() {
    let network = NetworkPolicy {
        allowed_domains: vec!["example.com".parse().expect("domain rule")],
        ..NetworkPolicy::default()
    };
    let session = Session::new(&network).expect("start the session");
    assert!(session.proxy_port().is_some());
    assert_eq!(session.violations(), Vec::new());
}

#[test]
fn a_session_without_domains_has_no_proxy() {
    let session = Session::new(&NetworkPolicy::default()).expect("start the session");
    assert!(session.proxy_port().is_none());
}
