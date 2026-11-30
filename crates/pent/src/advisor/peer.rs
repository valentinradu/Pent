//! The owner of the server of the advisor.
//!
//! A port on loopback above 1024 needs no privilege, so another user of
//! the machine can listen on the port of the advisor when the server does not
//! run. pentd sends the API key and the case (paths, command lines, rules)
//! only to a server of the same user or of root. The kernel names the
//! owner of each socket in `/proc/net/tcp` and `/proc/net/tcp6`: pentd
//! finds the socket of the server side of its own connection (or, when
//! the server did not take the connection yet, the listening socket).

use std::net::{SocketAddr, TcpStream};

use super::AdvisorError;

/// The state of a listening socket in `/proc/net/tcp`.
const LISTEN: &str = "0A";

/// Check that the server end of `stream` belongs to the user `own` or to
/// root.
///
/// A connection to an IPv4 address can reach a dual-stack listener on
/// `[::]`: the kernel then lists the server socket in `/proc/net/tcp6`, with
/// the IPv4-mapped address (`::ffff:127.0.0.1`). So for IPv4 the check looks
/// in both tables.
///
/// # Errors
/// Returns `AdvisorError::Owner` when another user owns the server, or when
/// pentd cannot find the owner.
pub(crate) fn check(stream: &TcpStream, own: u32) -> Result<(), AdvisorError> {
    let io = |e: std::io::Error| AdvisorError::Owner(format!("cannot read the addresses: {e}"));
    let client = stream.local_addr().map_err(io)?;
    let server = stream.peer_addr().map_err(io)?;
    let mut tries = vec![(table_of(server), server, client)];
    if let (SocketAddr::V4(s), SocketAddr::V4(c)) = (server, client) {
        tries.push(("/proc/net/tcp6", mapped(s), mapped(c)));
    }
    let mut read = Vec::new();
    for (table, server, client) in tries {
        let Ok(text) = std::fs::read_to_string(table) else {
            continue;
        };
        read.push(table);
        if let Some(uid) = owner_in(&text, server, client) {
            return if uid == own || uid == 0 {
                Ok(())
            } else {
                Err(AdvisorError::Owner(format!(
                    "the user {uid} owns the server on {server}, not the user {own}"
                )))
            };
        }
    }
    Err(AdvisorError::Owner(if read.is_empty() {
        "pentd cannot read /proc/net/tcp or /proc/net/tcp6".to_string()
    } else {
        format!(
            "no owner of the server on {server} in {}",
            read.join(" or ")
        )
    }))
}

/// The table of `/proc/net` for the family of `addr`.
const fn table_of(addr: SocketAddr) -> &'static str {
    match addr {
        SocketAddr::V4(_) => "/proc/net/tcp",
        SocketAddr::V6(_) => "/proc/net/tcp6",
    }
}

/// The IPv4-mapped IPv6 form of `addr`, as a dual-stack socket sees it.
fn mapped(addr: std::net::SocketAddrV4) -> SocketAddr {
    SocketAddr::new(
        std::net::IpAddr::V6(addr.ip().to_ipv6_mapped()),
        addr.port(),
    )
}

/// The owner of the server socket of the connection from `client` to
/// `server` in the text of a `/proc/net/tcp` table: the connected socket,
/// else the listening socket of `server`, else a listening socket on the
/// port of `server` for each address (`0.0.0.0` or `[::]`).
fn owner_in(table: &str, server: SocketAddr, client: SocketAddr) -> Option<u32> {
    let server_hex = hex(server);
    let client_hex = hex(client);
    let any_ip = match server {
        SocketAddr::V4(_) => std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        SocketAddr::V6(_) => std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    };
    let any_hex = hex(SocketAddr::new(any_ip, server.port()));
    let rows: Vec<Vec<&str>> = table
        .lines()
        .skip(1)
        .map(|l| l.split_whitespace().collect())
        .collect();
    let is = |row: &[&str], i: usize, want: &str| row.get(i).is_some_and(|f| *f == want);
    rows.iter()
        .find(|r| is(r, 1, &server_hex) && is(r, 2, &client_hex))
        .or_else(|| {
            rows.iter()
                .find(|r| is(r, 1, &server_hex) && is(r, 3, LISTEN))
        })
        .or_else(|| rows.iter().find(|r| is(r, 1, &any_hex) && is(r, 3, LISTEN)))
        .and_then(|row| row.get(7).and_then(|u| u.parse::<u32>().ok()))
}

/// The form of `addr` in `/proc/net/tcp`: each group of four bytes of the
/// address as one number in the byte order of the machine, then the port.
fn hex(addr: SocketAddr) -> String {
    let groups: Vec<String> = match addr {
        SocketAddr::V4(a) => vec![format!("{:08X}", u32::from_ne_bytes(a.ip().octets()))],
        SocketAddr::V6(a) => a
            .ip()
            .octets()
            .chunks(4)
            .map(|c| {
                let mut word = [0_u8; 4];
                word.copy_from_slice(c);
                format!("{:08X}", u32::from_ne_bytes(word))
            })
            .collect(),
    };
    format!("{}:{:04X}", groups.concat(), addr.port())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests {
    use super::*;
    use std::net::TcpListener;

    const HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    fn row(local: &str, rem: &str, st: &str, uid: u32) -> String {
        format!(
            "   0: {local} {rem} {st} 00000000:00000000 00:00000000 00000000  {uid}        0 1 1\n"
        )
    }

    #[test]
    fn the_owner_is_the_server_side_of_the_connection_or_the_listener() {
        let server: SocketAddr = "127.0.0.1:8012".parse().unwrap();
        let client: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let (s, c) = (hex(server), hex(client));
        let listen = row(&s, "00000000:0000", LISTEN, 1001);
        let accepted = row(&s, &c, "01", 1002);
        let ours = row(&c, &s, "01", 1000);
        let table = format!("{HEADER}{listen}{accepted}{ours}");
        assert_eq!(owner_in(&table, server, client), Some(1002));
        let table = format!("{HEADER}{listen}{ours}");
        assert_eq!(owner_in(&table, server, client), Some(1001));
        let table = format!("{HEADER}{ours}");
        assert_eq!(owner_in(&table, server, client), None);
    }

    /// A dual-stack listener on `[::]` that took a connection to 127.0.0.1:
    /// the server socket is in tcp6 with the IPv4-mapped address, and the
    /// listener has the address `[::]`.
    #[test]
    fn a_dual_stack_server_is_found_by_its_mapped_address() {
        let server: std::net::SocketAddrV4 = "127.0.0.1:8012".parse().unwrap();
        let client: std::net::SocketAddrV4 = "127.0.0.1:40000".parse().unwrap();
        let (s6, c6) = (mapped(server), mapped(client));
        let any6 = hex("[::]:8012".parse().unwrap());
        if cfg!(target_endian = "little") {
            assert_eq!(hex(s6), "0000000000000000FFFF00000100007F:1F4C");
            assert_eq!(any6, "00000000000000000000000000000000:1F4C");
        }
        let accepted = row(&hex(s6), &hex(c6), "01", 1002);
        let listen = row(&any6, &format!("{}:0000", "0".repeat(32)), LISTEN, 1003);
        assert_eq!(
            owner_in(&format!("{HEADER}{listen}{accepted}"), s6, c6),
            Some(1002)
        );
        assert_eq!(owner_in(&format!("{HEADER}{listen}"), s6, c6), Some(1003));
        // The IPv4 table has no row of this server.
        assert_eq!(
            owner_in(HEADER, SocketAddr::V4(server), SocketAddr::V4(client)),
            None
        );
    }

    /// A real dual-stack listener on `[::]` of this user passes the check
    /// for a connection to 127.0.0.1.
    #[test]
    fn a_real_dual_stack_listener_passes() {
        let Ok(listener) = TcpListener::bind("[::]:0") else {
            eprintln!("skip: no IPv6 on this machine");
            return;
        };
        let port = listener.local_addr().unwrap().port();
        let Ok(stream) = TcpStream::connect(("127.0.0.1", port)) else {
            eprintln!("skip: the listener on [::] is not dual-stack (bindv6only)");
            return;
        };
        assert!(check(&stream, pent_settings::current_uid()).is_ok());
        drop(listener);
    }

    #[test]
    fn the_address_has_the_form_of_the_kernel() {
        let v4: SocketAddr = "127.0.0.1:8012".parse().unwrap();
        let v6: SocketAddr = "[::1]:8012".parse().unwrap();
        if cfg!(target_endian = "little") {
            assert_eq!(hex(v4), "0100007F:1F4C");
            assert_eq!(hex(v6), "00000000000000000000000001000000:1F4C");
        }
    }

    /// A server of the same user passes; the check refuses each other
    /// user but root.
    #[test]
    fn a_server_of_the_same_user_passes_and_another_user_does_not() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let own = pent_settings::current_uid();
        assert!(check(&stream, own).is_ok());
        let other = own.wrapping_add(1).max(1);
        if own != 0 {
            assert!(matches!(check(&stream, other), Err(AdvisorError::Owner(_))));
        }
        drop(listener);
    }
}
