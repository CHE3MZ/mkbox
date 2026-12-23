//! Discover what the host can currently provide.

use mkbox_core::Availability;

use crate::acl::Sid;
use crate::credentials;

/// What this host can currently provide.
///
/// PSEC probing is not reliable on current builds, so it is reported absent.
/// The elevated tier is available once the setup script has provisioned the
/// account and stored its password.
#[must_use]
pub fn availability() -> Availability {
    Availability {
        psec: crate::psec::available(),
        elevated_provisioned: elevated(),
        ..Availability::default()
    }
}

fn elevated() -> bool {
    let account =
        credentials::read().is_ok_and(|credentials| Sid::from_account(&credentials.user).is_ok());
    account && crate::wfp::is_installed().unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::availability;

    #[test]
    fn psec_is_reported_absent() {
        assert!(!availability().psec);
    }
}
