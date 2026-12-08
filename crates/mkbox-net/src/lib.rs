//! Network policy enforcement for mkbox.
//!
//! This crate turns a [`NetworkPolicy`] into enforcement: an HTTP and SOCKS
//! proxy that checks the allow and deny lists per request, a DNS guard that
//! refuses addresses an allowed name must not resolve to, and, behind a
//! feature, TLS termination. It is a member of the workspace so the facade can
//! depend on it and keep the TLS stack optional.
//!
//! [`NetworkPolicy`]: https://docs.rs/mkbox-core/latest/mkbox_core/struct.NetworkPolicy.html
