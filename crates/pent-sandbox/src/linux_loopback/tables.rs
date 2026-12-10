//! The listening sockets of the child and of the host, from the tables of
//! `/proc/<pid>/net/tcp` and `tcp6`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

/// The state `TCP_LISTEN` in `/proc/<pid>/net/tcp`.
pub(super) const TCP_LISTEN: &str = "0A";

/// Return true if a socket of the task `tid` listens on an address that
/// takes a connection to `dest`.
///
/// `/proc/<tid>/net/tcp` and `tcp6` show the sockets of the network
/// namespace of the task, so the answer is about the namespace of the
/// child.
pub(crate) fn child_listens(tid: u32, dest: SocketAddr) -> bool {
    ["tcp", "tcp6"].iter().any(|table| {
        std::fs::read_to_string(format!("/proc/{tid}/net/{table}"))
            .is_ok_and(|text| table_listens(&text, dest))
    })
}

/// How long [`HostTables`] keeps one read of the tables of the host for a
/// port that a socket of the host serves.
pub(super) const HOST_TABLE_AGE: Duration = Duration::from_secs(1);

/// How long [`HostTables`] keeps one read for a port that no socket of the
/// host served at the read. A server that a script starts just before the
/// program must not stay hidden for the full [`HOST_TABLE_AGE`].
pub(super) const HOST_TABLE_MISS_AGE: Duration = Duration::from_millis(100);

/// The listening sockets of the network of the host, from
/// `/proc/self/net/tcp` and `tcp6` of the process of pent. The supervisor
/// reads them at most one time in [`HOST_TABLE_AGE`] for a served port, so
/// a program that connects many times pays one read in that time. For a
/// port that the last read did not show, it reads again after
/// [`HOST_TABLE_MISS_AGE`].
#[derive(Debug, Default)]
pub(crate) struct HostTables {
    read_at: Option<Instant>,
    text: String,
}

impl HostTables {
    /// Return true if a socket of the host listens on an address that takes
    /// a connection to `dest`. A server that started less than
    /// [`HOST_TABLE_MISS_AGE`] ago can be missing.
    pub(crate) fn listens(&mut self, dest: SocketAddr) -> bool {
        let age = self.read_at.map(|at| at.elapsed());
        if age.is_some_and(|age| age < HOST_TABLE_AGE) && table_listens(&self.text, dest) {
            return true;
        }
        if age.is_some_and(|age| age < HOST_TABLE_MISS_AGE) {
            return false;
        }
        self.text = ["tcp", "tcp6"]
            .iter()
            .filter_map(|t| std::fs::read_to_string(format!("/proc/self/net/{t}")).ok())
            .collect::<Vec<_>>()
            .join("\n");
        self.read_at = Some(Instant::now());
        table_listens(&self.text, dest)
    }
}

/// Return true if the text of `/proc/<pid>/net/tcp` or `tcp6` has a
/// listening socket that takes a connection to `dest`. The columns are
/// `sl local_address rem_address st ...`; `local_address` is
/// `<address>:<port>` in hexadecimal.
pub(super) fn table_listens(text: &str, dest: SocketAddr) -> bool {
    text.lines().skip(1).any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (Some(local), Some(state)) = (fields.get(1), fields.get(3)) else {
            return false;
        };
        let Some((addr, port)) = local.rsplit_once(':') else {
            return false;
        };
        *state == TCP_LISTEN
            && u16::from_str_radix(port, 16).ok() == Some(dest.port())
            && parse_proc_addr(addr).is_some_and(|listener| takes(listener, dest.ip()))
    })
}

/// Parse an address of `/proc/<pid>/net/tcp` (8 hexadecimal digits) or
/// `tcp6` (32 digits). The kernel prints each 32-bit word of the address as
/// it is in memory, in the byte order of the machine.
pub(super) fn parse_proc_addr(hex: &str) -> Option<IpAddr> {
    let mut bytes = Vec::with_capacity(16);
    for start in (0..hex.len()).step_by(8) {
        let word = u32::from_str_radix(hex.get(start..start.checked_add(8)?)?, 16).ok()?;
        bytes.extend_from_slice(&word.to_ne_bytes());
    }
    match bytes.len() {
        4 => <[u8; 4]>::try_from(bytes.as_slice())
            .ok()
            .map(|b| IpAddr::V4(Ipv4Addr::from(b))),
        16 => <[u8; 16]>::try_from(bytes.as_slice())
            .ok()
            .map(|b| IpAddr::V6(Ipv6Addr::from(b))),
        _ => None,
    }
}

/// Return true if a socket that listens on `listener` takes a connection to
/// `dest`: the same address, or an unspecified address of a family that
/// reaches `dest`.
///
/// A socket on `::` takes IPv4 too, unless it has `IPV6_V6ONLY`, which the
/// table does not show. The function then answers yes, and the connection
/// stays in the namespace of the child.
pub(super) fn takes(listener: IpAddr, dest: IpAddr) -> bool {
    let dest_v4 = match dest {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    };
    match listener {
        IpAddr::V4(v4) => dest_v4.is_some_and(|d| v4.is_unspecified() || v4 == d),
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || listener == dest
                || (dest_v4.is_some() && v6.to_ipv4_mapped() == dest_v4)
        }
    }
}
