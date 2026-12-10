//! The plan of the seccomp supervisor for a spawn: the control of the Unix
//! sockets and of the loopback of the host.

use crate::{NetworkMode, SandboxConfig, SandboxError};
use pent_rules::RESOLVER_SOCKETS;
use std::path::PathBuf;

/// Start the seccomp supervisor of a spawn, when the spawn needs one.
///
/// `runtime_mask` is the runtime directory of pent, which the child never
/// reaches.
///
/// # Errors
/// Returns the error of [`crate::linux_watch::start_recorder`].
pub(super) fn start_supervisor(
    config: &SandboxConfig,
    enforce: bool,
    net_flag: libc::c_int,
    runtime_mask: &[PathBuf],
) -> Result<Option<crate::linux_watch::RecorderSetup>, SandboxError> {
    // The seccomp supervisor. Its thread starts before `spawn`: the child
    // sends the listener file descriptor during `spawn`, and its `execve`
    // waits for an answer from the supervisor.
    //
    // The supervisor controls each `connect(2)` and each send with an
    // address to a Unix socket, and each TCP connection to the loopback.
    // The cost is one notification for each such call of the child.
    // An abstract name belongs to a network namespace. With its own
    // namespace the child reaches only its own names; with
    // `--network unrestricted` it reaches the names of the host.
    let abstract_names = if net_flag == 0 {
        crate::linux_unixconn::AbstractNames::Shared
    } else {
        crate::linux_unixconn::AbstractNames::Private
    };
    let unix_policy =
        crate::linux_unixconn::UnixPolicy::new(&config.unix_sockets, abstract_names, runtime_mask);
    // A resolver socket reaches the network past the proxy, so the
    // sandbox masks it in its own network namespace. A question for it
    // would offer a way around the proxy, and glibc tries `nscd` on each
    // lookup of a name, so such a connection gets the refusal at once.
    let unix_policy = if net_flag == 0 {
        unix_policy
    } else {
        unix_policy.with_never_ask(RESOLVER_SOCKETS)
    };
    let unix = if enforce {
        crate::linux_unixconn::UnixControl::Enforce(unix_policy)
    } else {
        crate::linux_unixconn::UnixControl::Observe(unix_policy)
    };
    // A TCP connection to the loopback of the host. With its own network
    // namespace the child reaches only the ports that the policy opens,
    // through the supervisor; with `--network unrestricted` it shares the
    // loopback of the host.
    let loopback = if net_flag == 0 {
        crate::linux_loopback::LoopbackControl::Shared
    } else {
        // In proxy mode the child makes the listeners of the proxy and of
        // the DNS server in its namespace (see `linux_proxynet.rs`).
        let pent = if matches!(config.network, NetworkMode::ProxyOnly { .. }) {
            let proxy = crate::linux_proxynet::CHILD_PROXY_PORT;
            vec![
                crate::linux_proxynet::child_proxy_addr(),
                std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, proxy)),
                std::net::SocketAddr::from((
                    std::net::Ipv4Addr::LOCALHOST,
                    crate::linux_proxynet::CHILD_DNS_PORT,
                )),
            ]
        } else {
            Vec::new()
        };
        crate::linux_loopback::LoopbackControl::Private {
            ports: config.localhost.clone(),
            pent,
        }
    };
    Ok(if enforce || loopback.is_active() {
        Some(crate::linux_watch::start_recorder(
            crate::linux_watch::RecorderPlan {
                unix,
                loopback,
                decider: config.decider.clone(),
            },
        )?)
    } else {
        None
    })
}
