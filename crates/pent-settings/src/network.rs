//! The network mode of a sandbox ([`NetworkMode`]) and its TOML form.

use serde::{Deserialize, Serialize};

/// Network isolation mode for sandboxed processes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
// Deserialization goes through `NetworkModeRepr`: serde ignores unknown keys
// of a unit variant in an internally tagged enum, also with
// `deny_unknown_fields`.
#[serde(tag = "mode", rename_all = "snake_case", from = "NetworkModeRepr")]
pub enum NetworkMode {
    /// Unrestricted network access.
    Unrestricted,
    /// Only loopback (127.0.0.1 / `::1`) is reachable.
    LocalhostOnly,
    /// Route all traffic through a local proxy at the given address.
    ///
    /// `proxy_addr` and `dns_port` are assigned at runtime when the proxy
    /// server starts; they are not read from or written to config files.
    ///
    /// On Linux, the sandbox ignores both values: the child makes the proxy
    /// listeners on fixed loopback ports in its own network namespace
    /// (`pent_sandbox::child_proxy_addr`).
    ProxyOnly {
        /// The address of the proxy as the child sees it.
        #[serde(skip, default = "default_proxy_addr")]
        proxy_addr: std::net::SocketAddr,
        /// The port of the DNS server of the proxy as the child sees it.
        #[serde(skip)]
        dns_port: u16,
    },
    /// No network access at all.
    #[default]
    Blocked,
}

fn default_proxy_addr() -> std::net::SocketAddr {
    std::net::SocketAddr::from(([127, 0, 0, 1], 0))
}

/// The TOML form of [`NetworkMode`]: a table with only the `mode` key.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkModeRepr {
    mode: NetworkModeKind,
}

/// The values of the `mode` key.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum NetworkModeKind {
    Unrestricted,
    LocalhostOnly,
    ProxyOnly,
    Blocked,
}

impl From<NetworkModeRepr> for NetworkMode {
    fn from(repr: NetworkModeRepr) -> Self {
        match repr.mode {
            NetworkModeKind::Unrestricted => Self::Unrestricted,
            NetworkModeKind::LocalhostOnly => Self::LocalhostOnly,
            NetworkModeKind::ProxyOnly => Self::ProxyOnly {
                proxy_addr: default_proxy_addr(),
                dns_port: 0,
            },
            NetworkModeKind::Blocked => Self::Blocked,
        }
    }
}

#[cfg(test)]
mod tests;
