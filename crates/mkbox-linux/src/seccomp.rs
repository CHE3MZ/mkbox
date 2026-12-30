//! Seccomp filter shared by the bubblewrap and Landlock helpers.

use std::collections::BTreeMap;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};

/// Block kernel surfaces that could bypass the sandbox.
///
/// The filter allows everything except a fixed list of dangerous syscalls.
/// When nested namespaces are not allowed, `unshare` and `setns` are blocked
/// too. When traffic is routed through the local proxy, socket creation is
/// limited to IP and Unix families so raw and netlink sockets cannot be used
/// inside the private network namespace.
///
/// # Errors
///
/// Returns the reason when the architecture is unsupported or the filter
/// cannot be compiled or installed.
pub fn apply_seccomp(allow_nested_namespaces: bool, proxy_routed: bool) -> Result<(), String> {
    let mut syscalls = vec![
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_userfaultfd,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_open_by_handle_at,
    ];
    if !allow_nested_namespaces {
        syscalls.push(libc::SYS_setns);
        syscalls.push(libc::SYS_unshare);
    }
    let mut filter: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for syscall in syscalls {
        filter.insert(syscall, Vec::new());
    }

    if proxy_routed {
        let condition = |family: i64| -> Result<SeccompCondition, String> {
            SeccompCondition::new(
                0,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::Ne,
                family.cast_unsigned(),
            )
            .map_err(|error| error.to_string())
        };
        let socket_rule = SeccompRule::new(vec![
            condition(i64::from(libc::AF_UNIX))?,
            condition(i64::from(libc::AF_INET))?,
            condition(i64::from(libc::AF_INET6))?,
        ])
        .map_err(|error| error.to_string())?;
        let socketpair_rule = SeccompRule::new(vec![condition(i64::from(libc::AF_UNIX))?])
            .map_err(|error| error.to_string())?;
        filter.insert(libc::SYS_socket, vec![socket_rule]);
        filter.insert(libc::SYS_socketpair, vec![socketpair_rule]);
    }

    let arch: seccompiler::TargetArch = std::env::consts::ARCH
        .try_into()
        .map_err(|_| "unsupported architecture".to_owned())?;
    let program: BpfProgram = SeccompFilter::new(
        filter,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        arch,
    )
    .map_err(|error| error.to_string())?
    .try_into()
    .map_err(|error: seccompiler::BackendError| error.to_string())?;
    seccompiler::apply_filter(&program).map_err(|error| error.to_string())
}
