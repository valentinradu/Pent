//! The event type that each layer of the sandbox emits (the FUSE server, the
//! supervisor, the proxy).
//!
//! An access has one of two outcomes: it went through, or the sandbox
//! denied it. The guard list does not block an access: it makes the access
//! sensitive (see [`crate::class`]).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// The process that caused an event.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessInfo {
    /// The process ID.
    pub pid: u32,
    /// The short process name (`comm`). Empty when the recorder does not
    /// know it.
    pub name: String,
}

/// A filesystem operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FsOp {
    /// List the names of a directory (the FUSE server of `pent run`).
    List,
    /// Open for reading, or read a directory.
    Read,
    /// Open an existing file for writing, truncate it, or change its mode.
    Write,
    /// Create a file, a directory or a link.
    Create,
    /// Delete a file or a directory, or rename it away.
    Delete,
    /// Execute a file.
    Exec,
}

/// The result of an access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Outcome {
    /// The access went through.
    Allowed,
    /// The sandbox policy of `pent run` denied the access (or the recorder
    /// predicts that the policy denies it).
    Denied,
}

/// The protocol of a network connection through the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetProtocol {
    /// SOCKS5 `CONNECT`.
    Socks5,
    /// HTTP `CONNECT`.
    HttpConnect,
}

/// One recorded access.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum WatchEvent {
    /// A filesystem access. `path` is absolute and canonical where the
    /// recorder can resolve it. Recorders do not follow the last symbolic
    /// link: for a link, they emit the link path and also the target path.
    Fs {
        /// The operation.
        op: FsOp,
        /// The absolute path.
        path: PathBuf,
        /// The process.
        process: ProcessInfo,
        /// The result.
        outcome: Outcome,
    },
    /// A `connect()` to a Unix socket.
    UnixConnect {
        /// The socket path, or `@name` for an abstract socket.
        target: String,
        /// The process.
        process: ProcessInfo,
        /// The result.
        outcome: Outcome,
    },
    /// A DNS query to the proxy resolver.
    Dns {
        /// The queried name, normalized (lowercase ASCII, no trailing dot).
        name: String,
        /// The query type (`A`, `AAAA`, ...).
        qtype: String,
        /// The result.
        outcome: Outcome,
    },
    /// A direct TCP `connect()` to a port on the loopback of the host
    /// (`127.0.0.0/8`, `::1`). The seccomp supervisor sends it.
    ///
    /// The proxy does not send this event. For a request for `localhost` or
    /// a loopback address it sends [`WatchEvent::Connect`] with that host,
    /// and the summary counts it as a port on the loopback too.
    ///
    /// On Linux, a connection to a server that the program itself runs in
    /// the sandbox gives no event.
    LocalhostConnect {
        /// The destination port.
        port: u16,
        /// The process.
        process: ProcessInfo,
        /// The result.
        outcome: Outcome,
    },
    /// A TCP connection through the proxy.
    Connect {
        /// The destination host: a normalized domain name when the proxy
        /// knows it (from the request, the TLS SNI or the DNS cache), else
        /// the IP address as text.
        host: String,
        /// The destination port.
        port: u16,
        /// The proxy protocol.
        protocol: NetProtocol,
        /// The result.
        outcome: Outcome,
    },
}

impl WatchEvent {
    /// Return the outcome of the event.
    #[must_use]
    pub const fn outcome(&self) -> Outcome {
        match self {
            Self::Fs { outcome, .. }
            | Self::UnixConnect { outcome, .. }
            | Self::Dns { outcome, .. }
            | Self::LocalhostConnect { outcome, .. }
            | Self::Connect { outcome, .. } => *outcome,
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)] // a test that reaches a branch it must not reach fails
mod tests;
