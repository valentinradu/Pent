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
/// # Errors
/// Returns `AdvisorError::Owner` when another user owns the server, or when
/// pentd cannot find the owner.
pub(crate) fn check(stream: &TcpStream, own: u32) -> Result<(), AdvisorError> {
    let io = |e: std::io::Error| AdvisorError::Owner(format!("cannot read the addresses: {e}"));
    let client = stream.local_addr().map_err(io)?;
    let server = stream.peer_addr().map_err(io)?;
    let table = match server {
        SocketAddr::V4(_) => "/proc/net/tcp",
        SocketAddr::V6(_) => "/proc/net/tcp6",
    };
    let text = std::fs::read_to_string(table)
        .map_err(|e| AdvisorError::Owner(format!("cannot read {table}: {e}")))?;
    match owner_in(&text, server, client) {
        Some(uid) if uid == own || uid == 0 => Ok(()),
        Some(uid) => Err(AdvisorError::Owner(format!(
            "the user {uid} owns the server on {server}, not the user {own}"
        ))),
        None => Err(AdvisorError::Owner(format!(
            "no owner of the server on {server} in {table}"
        ))),
    }
}

/// The owner of the server socket of the connection from `client` to
/// `server` in the text of a `/proc/net/tcp` table: the connected socket,
/// else the listening socket of `server`.
fn owner_in(table: &str, server: SocketAddr, client: SocketAddr) -> Option<u32> {
    let server_hex = hex(server);
    let client_hex = hex(client);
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
