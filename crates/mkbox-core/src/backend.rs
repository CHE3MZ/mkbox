//! Backend selection and the capabilities each backend can enforce.

use std::path::PathBuf;

use crate::error::{Result, SandboxError};
use crate::policy::SandboxPolicy;

/// Backend tuning read from a config file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackendOptions {
    /// Whether the command runs under a pseudo-terminal.
    pub pty: bool,
    /// Linux tuning.
    pub linux: LinuxOptions,
    /// macOS tuning.
    pub macos: MacosOptions,
    /// Windows tuning.
    pub windows: WindowsOptions,
}

/// Linux backend tuning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxOptions {
    /// A specific bubblewrap path, or the system one.
    pub bwrap_path: Option<PathBuf>,
    /// Whether the Landlock layer is applied inside the sandbox.
    pub landlock: bool,
    /// Whether the sandbox may create nested user namespaces.
    pub allow_nested_user_namespaces: bool,
}

impl Default for LinuxOptions {
    fn default() -> Self {
        Self {
            bwrap_path: None,
            landlock: true,
            allow_nested_user_namespaces: false,
        }
    }
}

/// macOS backend tuning.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacosOptions {
    /// Whether Apple events are allowed.
    pub allow_apple_events: bool,
    /// Mach service names the sandbox may look up.
    pub allow_mach_lookup: Vec<String>,
}

/// Windows backend tuning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsOptions {
    /// The proxy port range the fence permits.
    pub proxy_port_range: (u16, u16),
    /// Load the sandbox account's profile for the elevated launch.
    ///
    /// Off by default so the launch neither creates nor loads a profile
    /// directory. Turn it on when a sandboxed program needs `HKCU` or the
    /// per-user shell folders.
    pub logon_with_profile: bool,
    /// Optional JSON state file that tracks persistent deny-read ACLs.
    ///
    /// Off by default so ordinary runs leave no ACL state behind.
    pub deny_read_state_path: Option<PathBuf>,
    /// Pass long environment payloads through numbered chunks.
    ///
    /// Off by default; intended for library callers with large configs.
    pub chunked_env: bool,
    /// Optional token that kills the process tree when cancelled.
    pub cancel: Option<crate::cancel::CancellationToken>,
}

impl Default for WindowsOptions {
    fn default() -> Self {
        Self {
            proxy_port_range: (60080, 60089),
            logon_with_profile: false,
            deny_read_state_path: None,
            chunked_env: false,
            cancel: None,
        }
    }
}

/// The backend the caller asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    /// Pick the strongest backend the host supports and the policy allows.
    Auto,
    /// The Linux bubblewrap backend, and nothing else.
    Bwrap,
    /// The Linux Landlock backend, and nothing else.
    Landlock,
    /// The macOS seatbelt backend, and nothing else.
    Seatbelt,
    /// The Windows PSEC backend, and nothing else.
    Psec,
    /// The provisioned Windows account with the kernel network fence.
    Elevated,
    /// The account-free Windows backend, with proxy only egress.
    Restricted,
}

/// The operating system mkbox is running on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    /// Linux.
    Linux,
    /// macOS.
    Macos,
    /// Windows.
    Windows,
}

impl Platform {
    /// The platform this process is running on.
    #[must_use]
    pub fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::Linux
        }
        #[cfg(target_os = "macos")]
        {
            Self::Macos
        }
        #[cfg(windows)]
        {
            Self::Windows
        }
    }
}

/// What the host can currently provide, discovered at runtime.
#[expect(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Availability {
    /// PSEC is present and usable. Only meaningful on Windows.
    pub psec: bool,
    /// The elevated Windows account and filters have been provisioned.
    pub elevated_provisioned: bool,
    /// Bubblewrap is installed. Only meaningful on Linux.
    pub bwrap: bool,
    /// The kernel supports Landlock. Only meaningful on Linux.
    pub landlock: bool,
}

impl Default for Availability {
    fn default() -> Self {
        Self {
            psec: false,
            elevated_provisioned: false,
            bwrap: true,
            landlock: true,
        }
    }
}

/// A concrete backend that can run a sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// bubblewrap with seccomp and Landlock on Linux.
    LinuxBwrap,
    /// Landlock and seccomp on Linux, without namespaces or extra binaries.
    LinuxLandlock,
    /// Seatbelt on macOS.
    MacosSeatbelt,
    /// The restricted-token Windows backend. It has no kernel network fence.
    WindowsRestricted,
    /// The provisioned Windows account with WFP filters.
    WindowsElevated,
    /// The Windows Process Security Environment.
    WindowsPsec,
}

/// What a backend needs on the host before it can start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prerequisite {
    /// No external tool or setup step is needed.
    None,
    /// bubblewrap must be on PATH or named by `linux.bwrap_path`.
    Bwrap,
    /// The kernel must support Landlock.
    Landlock,
    /// The macOS seatbelt tool must be present.
    SandboxExec,
    /// The Windows Process Security Environment APIs must be available.
    Psec,
    /// The Windows sandbox account and egress fence must be provisioned.
    ElevatedSetup,
}

impl Tier {
    /// The host prerequisite this tier needs before it can run.
    #[must_use]
    pub const fn prerequisite(self) -> Prerequisite {
        match self {
            Self::LinuxBwrap => Prerequisite::Bwrap,
            Self::LinuxLandlock => Prerequisite::Landlock,
            Self::MacosSeatbelt => Prerequisite::SandboxExec,
            Self::WindowsRestricted => Prerequisite::None,
            Self::WindowsElevated => Prerequisite::ElevatedSetup,
            Self::WindowsPsec => Prerequisite::Psec,
        }
    }
}

/// How a backend controls network egress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkEnforcement {
    /// The kernel refuses egress except through the sandbox's own path.
    KernelFence,
    /// Egress is only controlled through a proxy the process could try to avoid.
    ProxyOnly,
    /// The backend does not control egress.
    None,
}

/// What a backend can enforce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxCapabilities {
    /// The backend can deny reads at chosen paths.
    pub fs_read_deny: bool,
    /// The backend can deny writes at chosen paths.
    pub fs_write_deny: bool,
    /// How the backend controls network egress.
    pub network: NetworkEnforcement,
    /// The backend needs a one time administrator setup before it can run.
    pub needs_provisioning: bool,
}

impl SandboxCapabilities {
    /// Whether these capabilities can enforce every requirement.
    #[must_use]
    pub fn satisfies(&self, requirements: &PolicyRequirements) -> bool {
        (!requirements.read_deny || self.fs_read_deny)
            && self.satisfies_without_read_deny(requirements)
    }

    /// Whether these capabilities can enforce every requirement except read
    /// denial. A backend that can only fall short on reads uses this to report a
    /// degraded read guarantee instead of failing outright.
    #[must_use]
    pub fn satisfies_without_read_deny(&self, requirements: &PolicyRequirements) -> bool {
        (!requirements.write_deny || self.fs_write_deny)
            && (!requirements.network_control || self.network != NetworkEnforcement::None)
    }
}

/// The parts of a policy that a backend has to be able to enforce.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PolicyRequirements {
    /// Some path must be unreadable.
    pub read_deny: bool,
    /// Some path must be unwritable.
    pub write_deny: bool,
    /// Network access must be controlled.
    pub network_control: bool,
}

impl PolicyRequirements {
    /// Work out what a policy needs from its backends.
    ///
    /// Egress is denied by default, so every policy asks for network control.
    #[must_use]
    pub fn from_policy(policy: &SandboxPolicy) -> Self {
        Self {
            read_deny: !policy.filesystem.deny_read.is_empty(),
            write_deny: !policy.filesystem.deny_write.is_empty(),
            network_control: true,
        }
    }
}

/// A backend together with the guarantees it gives for this policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolution {
    /// The backend that was chosen.
    pub tier: Tier,
    /// What that backend can enforce.
    pub capabilities: SandboxCapabilities,
    /// Every guarantee that is weaker than it could be on this host.
    pub degraded: Vec<DegradedReason>,
}

/// A weaker guarantee the caller should surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DegradedReason {
    /// The backend has no kernel network fence, so egress control is proxy only.
    NetworkProxyOnly,
    /// The backend cannot deny reads, so paths a policy denies stay readable.
    ReadDenyUnsupported,
    /// Bubblewrap was not found, so auto selection fell back to landlock.
    BwrapFallback,
}

impl Tier {
    /// The capabilities this backend reports.
    #[must_use]
    pub fn capabilities(self) -> SandboxCapabilities {
        match self {
            Self::LinuxBwrap | Self::MacosSeatbelt | Self::WindowsPsec => SandboxCapabilities {
                fs_read_deny: true,
                fs_write_deny: true,
                network: NetworkEnforcement::KernelFence,
                needs_provisioning: false,
            },
            Self::WindowsElevated => SandboxCapabilities {
                fs_read_deny: true,
                fs_write_deny: true,
                network: NetworkEnforcement::KernelFence,
                needs_provisioning: true,
            },
            Self::WindowsRestricted | Self::LinuxLandlock => SandboxCapabilities {
                fs_read_deny: false,
                fs_write_deny: true,
                network: NetworkEnforcement::ProxyOnly,
                needs_provisioning: false,
            },
        }
    }
}

/// Choose a backend for the policy.
///
/// [`Selection::Auto`] tries the strongest available backend first and keeps the
/// first one that can enforce the policy. Every other selection names one
/// backend and never falls back: it fails when that backend does not belong to
/// this operating system or is not available here.
///
/// The account-free Windows restricted tier is the one exception to a full
/// match: it can enforce writes and control egress through the proxy, but it
/// cannot deny reads. When that is the only shortfall, it is chosen with a
/// [`DegradedReason::ReadDenyUnsupported`] so the caller can warn instead of
/// failing, which matches how [`DegradedReason::NetworkProxyOnly`] is handled.
///
/// # Errors
///
/// Returns [`SandboxError::BackendRejected`] when an explicit backend was asked
/// for on a host that cannot run it, and [`SandboxError::Unsatisfiable`] when no
/// candidate can enforce the policy.
pub fn resolve(
    selection: Selection,
    platform: Platform,
    availability: Availability,
    policy: &SandboxPolicy,
) -> Result<Resolution> {
    let requirements = PolicyRequirements::from_policy(policy);
    let candidates = candidates(selection, platform, availability)?;

    for tier in candidates {
        let capabilities = tier.capabilities();
        let read_degraded = requirements.read_deny && !capabilities.fs_read_deny;
        let can_degrade_reads = matches!(tier, Tier::WindowsRestricted | Tier::LinuxLandlock);
        let acceptable = capabilities.satisfies(&requirements)
            || (can_degrade_reads
                && read_degraded
                && capabilities.satisfies_without_read_deny(&requirements));
        if !acceptable {
            continue;
        }
        let mut degraded = Vec::new();
        if matches!(tier, Tier::WindowsRestricted | Tier::LinuxLandlock) {
            degraded.push(DegradedReason::NetworkProxyOnly);
        }
        if selection == Selection::Auto
            && platform == Platform::Linux
            && tier == Tier::LinuxLandlock
        {
            degraded.push(DegradedReason::BwrapFallback);
        }
        if read_degraded {
            degraded.push(DegradedReason::ReadDenyUnsupported);
        }
        return Ok(Resolution {
            tier,
            capabilities,
            degraded,
        });
    }

    let reason = if platform == Platform::Linux && !availability.bwrap && !availability.landlock {
        "bubblewrap is not installed and this kernel does not support Landlock; install bubblewrap or use a Linux 5.13 or newer kernel"
    } else {
        "no backend on this host can enforce the policy"
    };
    Err(SandboxError::Unsatisfiable(reason.to_owned()))
}

fn candidates(
    selection: Selection,
    platform: Platform,
    availability: Availability,
) -> Result<Vec<Tier>> {
    match selection {
        Selection::Auto => Ok(match platform {
            Platform::Linux => linux_auto_order(availability),
            Platform::Macos => vec![Tier::MacosSeatbelt],
            Platform::Windows => windows_auto_order(availability),
        }),
        Selection::Bwrap => match platform {
            Platform::Linux => Ok(vec![Tier::LinuxBwrap]),
            _ => Err(rejected("bwrap", "it is only available on Linux")),
        },
        Selection::Landlock => match platform {
            Platform::Linux if availability.landlock => Ok(vec![Tier::LinuxLandlock]),
            Platform::Linux => Err(rejected(
                "landlock",
                "this kernel does not support Landlock; install bubblewrap or use a Linux 5.13 or newer kernel",
            )),
            _ => Err(rejected("landlock", "it is only available on Linux")),
        },
        Selection::Seatbelt => match platform {
            Platform::Macos => Ok(vec![Tier::MacosSeatbelt]),
            _ => Err(rejected("seatbelt", "it is only available on macOS")),
        },
        Selection::Psec => match platform {
            Platform::Windows if availability.psec => Ok(vec![Tier::WindowsPsec]),
            Platform::Windows => Err(rejected(
                "psec",
                "this Windows build does not provide the Process Security Environment APIs; use the restricted backend instead",
            )),
            _ => Err(rejected("psec", "it is only available on Windows")),
        },
        Selection::Elevated => match platform {
            Platform::Windows if availability.elevated_provisioned => {
                Ok(vec![Tier::WindowsElevated])
            }
            Platform::Windows => Err(rejected(
                "elevated",
                "the sandbox account and network fence are not set up; run 'mkbox --setup install' as administrator first",
            )),
            _ => Err(rejected("elevated", "it is only available on Windows")),
        },
        Selection::Restricted => match platform {
            Platform::Windows => Ok(vec![Tier::WindowsRestricted]),
            _ => Err(rejected("restricted", "it is only available on Windows")),
        },
    }
}

/// A rejected explicit backend choice.
fn rejected(backend: &str, reason: &str) -> SandboxError {
    SandboxError::BackendRejected {
        backend: backend.to_owned(),
        reason: reason.to_owned(),
    }
}

/// The Linux tiers to try, strongest first.
///
/// Bubblewrap comes first when it is installed. Landlock is the fallback for
/// hosts without bubblewrap or without unprivileged user namespaces, at the
/// cost of namespace isolation and read denial.
fn linux_auto_order(availability: Availability) -> Vec<Tier> {
    let mut tiers = Vec::new();
    if availability.bwrap {
        tiers.push(Tier::LinuxBwrap);
    }
    if availability.landlock {
        tiers.push(Tier::LinuxLandlock);
    }
    tiers
}

/// The Windows tiers to try, strongest first.
///
/// The provisioned elevated account is the default: it is the tier a machine is
/// set up for by `--setup`, and it has the kernel fence. PSEC is experimental
/// and only present on some hosts, so it is a fallback rather than the default,
/// and the fence-less restricted tier is last.
fn windows_auto_order(availability: Availability) -> Vec<Tier> {
    let mut tiers = Vec::new();
    if availability.elevated_provisioned {
        tiers.push(Tier::WindowsElevated);
    }
    if availability.psec {
        tiers.push(Tier::WindowsPsec);
    }
    tiers.push(Tier::WindowsRestricted);
    tiers
}

#[cfg(test)]
mod tests {
    use super::{
        Availability, DegradedReason, NetworkEnforcement, Platform, PolicyRequirements,
        Prerequisite, SandboxCapabilities, Selection, Tier, resolve,
    };
    use crate::error::SandboxError;
    use crate::policy::SandboxPolicy;
    use crate::policy::filesystem::{FilesystemPolicy, PathEntry};

    fn policy_with_read_deny() -> SandboxPolicy {
        SandboxPolicy {
            filesystem: FilesystemPolicy {
                deny_read: vec![PathEntry::glob("**/.env")],
                ..FilesystemPolicy::default()
            },
            ..SandboxPolicy::default()
        }
    }

    #[test]
    fn every_tier_names_its_prerequisite() {
        assert_eq!(Tier::LinuxBwrap.prerequisite(), Prerequisite::Bwrap);
        assert_eq!(
            Tier::MacosSeatbelt.prerequisite(),
            Prerequisite::SandboxExec
        );
        assert_eq!(Tier::WindowsPsec.prerequisite(), Prerequisite::Psec);
        assert_eq!(
            Tier::WindowsElevated.prerequisite(),
            Prerequisite::ElevatedSetup
        );
        assert_eq!(Tier::WindowsRestricted.prerequisite(), Prerequisite::None);
        assert_eq!(Tier::LinuxLandlock.prerequisite(), Prerequisite::Landlock);
    }

    #[test]
    fn linux_auto_uses_bubblewrap() {
        let resolution = resolve(
            Selection::Auto,
            Platform::Linux,
            Availability::default(),
            &SandboxPolicy::default(),
        )
        .expect("linux should resolve");
        assert_eq!(resolution.tier, Tier::LinuxBwrap);
        assert_eq!(resolution.degraded, Vec::new());
        assert_eq!(
            resolution.capabilities.network,
            NetworkEnforcement::KernelFence
        );
    }

    #[test]
    fn linux_auto_falls_back_to_landlock_and_warns() {
        let availability = Availability {
            bwrap: false,
            ..Availability::default()
        };
        let resolution = resolve(
            Selection::Auto,
            Platform::Linux,
            availability,
            &SandboxPolicy::default(),
        )
        .expect("linux should resolve to landlock");
        assert_eq!(resolution.tier, Tier::LinuxLandlock);
        assert_eq!(
            resolution.degraded,
            vec![
                DegradedReason::NetworkProxyOnly,
                DegradedReason::BwrapFallback,
            ]
        );
        assert_eq!(
            resolution.capabilities.network,
            NetworkEnforcement::ProxyOnly
        );
    }

    #[test]
    fn linux_auto_without_any_backend_reports_both_missing() {
        let availability = Availability {
            bwrap: false,
            landlock: false,
            ..Availability::default()
        };
        let error = resolve(
            Selection::Auto,
            Platform::Linux,
            availability,
            &SandboxPolicy::default(),
        )
        .expect_err("no backend available");
        assert!(error.to_string().contains("Landlock"), "{error}");
    }

    #[test]
    fn linux_landlock_selection_uses_landlock_without_fallback_warning() {
        let resolution = resolve(
            Selection::Landlock,
            Platform::Linux,
            Availability::default(),
            &SandboxPolicy::default(),
        )
        .expect("landlock should resolve");
        assert_eq!(resolution.tier, Tier::LinuxLandlock);
        assert_eq!(resolution.degraded, vec![DegradedReason::NetworkProxyOnly]);
    }

    #[test]
    fn linux_landlock_needs_kernel_support() {
        let availability = Availability {
            landlock: false,
            ..Availability::default()
        };
        let error = resolve(
            Selection::Landlock,
            Platform::Linux,
            availability,
            &SandboxPolicy::default(),
        )
        .expect_err("landlock needs kernel support");
        assert!(error.to_string().contains("Landlock"), "{error}");
    }

    #[test]
    fn linux_landlock_warns_that_read_deny_is_unsupported() {
        let resolution = resolve(
            Selection::Landlock,
            Platform::Linux,
            Availability::default(),
            &policy_with_read_deny(),
        )
        .expect("landlock should resolve with degraded reads");
        assert!(!resolution.capabilities.fs_read_deny);
        assert!(
            resolution
                .degraded
                .contains(&DegradedReason::ReadDenyUnsupported)
        );
    }

    #[test]
    fn macos_seatbelt_selection_uses_seatbelt() {
        let resolution = resolve(
            Selection::Seatbelt,
            Platform::Macos,
            Availability::default(),
            &SandboxPolicy::default(),
        )
        .expect("macos should resolve");
        assert_eq!(resolution.tier, Tier::MacosSeatbelt);
    }

    #[test]
    fn windows_auto_prefers_the_elevated_account() {
        let availability = Availability {
            psec: true,
            elevated_provisioned: true,
            ..Availability::default()
        };
        let resolution = resolve(
            Selection::Auto,
            Platform::Windows,
            availability,
            &SandboxPolicy::default(),
        )
        .expect("windows should resolve");
        assert_eq!(resolution.tier, Tier::WindowsElevated);
    }

    #[test]
    fn windows_auto_uses_psec_when_unprovisioned() {
        let availability = Availability {
            psec: true,
            elevated_provisioned: false,
            ..Availability::default()
        };
        let resolution = resolve(
            Selection::Auto,
            Platform::Windows,
            availability,
            &SandboxPolicy::default(),
        )
        .expect("windows should resolve");
        assert_eq!(resolution.tier, Tier::WindowsPsec);
    }

    #[test]
    fn windows_auto_uses_elevated_when_psec_is_missing() {
        let availability = Availability {
            psec: false,
            elevated_provisioned: true,
            ..Availability::default()
        };
        let resolution = resolve(
            Selection::Auto,
            Platform::Windows,
            availability,
            &SandboxPolicy::default(),
        )
        .expect("windows should resolve");
        assert_eq!(resolution.tier, Tier::WindowsElevated);
        assert_eq!(resolution.degraded, Vec::new());
    }

    #[test]
    fn windows_auto_falls_back_to_restricted_and_warns() {
        let resolution = resolve(
            Selection::Auto,
            Platform::Windows,
            Availability::default(),
            &SandboxPolicy::default(),
        )
        .expect("windows should resolve");
        assert_eq!(resolution.tier, Tier::WindowsRestricted);
        assert_eq!(resolution.degraded, vec![DegradedReason::NetworkProxyOnly]);
        assert_eq!(
            resolution.capabilities.network,
            NetworkEnforcement::ProxyOnly
        );
    }

    #[test]
    fn windows_restricted_warns_that_read_deny_is_unsupported() {
        let resolution = resolve(
            Selection::Auto,
            Platform::Windows,
            Availability::default(),
            &policy_with_read_deny(),
        )
        .expect("windows should resolve with a degraded read guarantee");
        assert_eq!(resolution.tier, Tier::WindowsRestricted);
        assert!(!resolution.capabilities.fs_read_deny);
        assert_eq!(
            resolution.degraded,
            vec![
                DegradedReason::NetworkProxyOnly,
                DegradedReason::ReadDenyUnsupported,
            ]
        );
    }

    #[test]
    fn the_account_free_tier_needs_no_provisioning() {
        assert!(!Tier::WindowsRestricted.capabilities().needs_provisioning);
        assert!(Tier::WindowsElevated.capabilities().needs_provisioning);
    }

    #[test]
    fn windows_restricted_selection_uses_restricted() {
        let resolution = resolve(
            Selection::Restricted,
            Platform::Windows,
            Availability::default(),
            &SandboxPolicy::default(),
        )
        .expect("windows should resolve");
        assert_eq!(resolution.tier, Tier::WindowsRestricted);
    }

    #[test]
    fn linux_bwrap_selection_uses_bubblewrap() {
        let resolution = resolve(
            Selection::Bwrap,
            Platform::Linux,
            Availability::default(),
            &SandboxPolicy::default(),
        )
        .expect("linux should resolve");
        assert_eq!(resolution.tier, Tier::LinuxBwrap);
    }

    #[test]
    fn windows_elevated_selection_uses_elevated_when_provisioned() {
        let availability = Availability {
            psec: false,
            elevated_provisioned: true,
            ..Availability::default()
        };
        let resolution = resolve(
            Selection::Elevated,
            Platform::Windows,
            availability,
            &SandboxPolicy::default(),
        )
        .expect("provisioned windows should resolve");
        assert_eq!(resolution.tier, Tier::WindowsElevated);
    }

    #[test]
    fn explicit_backends_are_rejected_on_the_wrong_platform() {
        let cases = [
            (Selection::Bwrap, Platform::Windows),
            (Selection::Bwrap, Platform::Macos),
            (Selection::Landlock, Platform::Windows),
            (Selection::Landlock, Platform::Macos),
            (Selection::Seatbelt, Platform::Linux),
            (Selection::Seatbelt, Platform::Windows),
            (Selection::Psec, Platform::Linux),
            (Selection::Psec, Platform::Macos),
            (Selection::Elevated, Platform::Linux),
            (Selection::Elevated, Platform::Macos),
            (Selection::Restricted, Platform::Linux),
            (Selection::Restricted, Platform::Macos),
        ];
        for (selection, platform) in cases {
            let error = resolve(
                selection,
                platform,
                Availability::default(),
                &SandboxPolicy::default(),
            )
            .expect_err("a wrong platform backend must be rejected");
            assert!(
                matches!(error, SandboxError::BackendRejected { .. }),
                "{selection:?} on {platform:?} gave {error}"
            );
        }
    }

    #[test]
    fn psec_without_support_is_rejected() {
        let error = resolve(
            Selection::Psec,
            Platform::Windows,
            Availability::default(),
            &SandboxPolicy::default(),
        )
        .expect_err("psec needs support");
        assert!(error.to_string().contains("psec"));
    }

    #[test]
    fn elevated_without_provisioning_is_rejected() {
        let error = resolve(
            Selection::Elevated,
            Platform::Windows,
            Availability::default(),
            &SandboxPolicy::default(),
        )
        .expect_err("elevated needs provisioning");
        assert!(error.to_string().contains("elevated"));
    }

    #[test]
    fn requirements_follow_the_policy() {
        let requirements = PolicyRequirements::from_policy(&policy_with_read_deny());
        assert!(requirements.read_deny);
        assert!(!requirements.write_deny);
        assert!(requirements.network_control);
    }

    #[test]
    fn capabilities_report_what_they_cannot_do() {
        let restricted = Tier::WindowsRestricted.capabilities();
        let requirements = PolicyRequirements {
            read_deny: false,
            write_deny: false,
            network_control: true,
        };
        assert!(restricted.satisfies(&requirements));

        let no_network = SandboxCapabilities {
            network: NetworkEnforcement::None,
            ..restricted
        };
        assert!(!no_network.satisfies(&requirements));
    }

    #[test]
    fn current_platform_matches_the_target() {
        #[cfg(target_os = "linux")]
        assert_eq!(Platform::current(), Platform::Linux);
        #[cfg(target_os = "macos")]
        assert_eq!(Platform::current(), Platform::Macos);
        #[cfg(windows)]
        assert_eq!(Platform::current(), Platform::Windows);
    }
}
