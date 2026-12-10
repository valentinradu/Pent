use super::host::connect_on_host;
use super::tables::{table_listens, HOST_TABLE_MISS_AGE};
use super::*;
use crate::linux_unixconn::FdFlags;
use pent_rules::Outcome;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv6Addr};
use std::net::{TcpListener, TcpStream};
use std::num::NonZeroU16;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The bytes of a `sockaddr_in` for `127.0.0.1:port`.
fn v4_bytes(octets: [u8; 4], port: u16) -> Vec<u8> {
    // The cast is exact: AF_INET is 2.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let mut bytes = (libc::AF_INET as u16).to_ne_bytes().to_vec();
    bytes.extend_from_slice(&port.to_be_bytes());
    bytes.extend_from_slice(&octets);
    bytes.extend_from_slice(&[0u8; 8]);
    bytes
}

/// The bytes of a `sockaddr_in6` for `[ip]:port`.
fn v6_bytes(ip: Ipv6Addr, port: u16) -> Vec<u8> {
    // The cast is exact: AF_INET6 is 10.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let mut bytes = (libc::AF_INET6 as u16).to_ne_bytes().to_vec();
    bytes.extend_from_slice(&port.to_be_bytes());
    bytes.extend_from_slice(&[0u8; 4]);
    bytes.extend_from_slice(&ip.octets());
    bytes.extend_from_slice(&[0u8; 4]);
    bytes
}

#[test]
fn an_address_parses_only_for_its_own_family() {
    let v4 = v4_bytes([127, 0, 0, 1], 5432);
    assert_eq!(
        parse_inet(&v4, libc::AF_INET),
        Some(SocketAddr::from(([127, 0, 0, 1], 5432)))
    );
    assert_eq!(parse_inet(&v4, libc::AF_INET6), None);
    assert_eq!(
        parse_inet(v4.get(..8).unwrap_or_default(), libc::AF_INET),
        None
    );

    let v6 = v6_bytes(Ipv6Addr::LOCALHOST, 11434);
    let parsed = parse_inet(&v6, libc::AF_INET6);
    assert_eq!(
        parsed.map(|a| (a.ip(), a.port())),
        Some((IpAddr::V6(Ipv6Addr::LOCALHOST), 11434))
    );
    // The kernel takes a `sockaddr_in6` without the scope field.
    assert!(parse_inet(v6.get(..24).unwrap_or_default(), libc::AF_INET6).is_some());
    assert_eq!(
        parse_inet(v6.get(..20).unwrap_or_default(), libc::AF_INET6),
        None
    );
    assert_eq!(parse_inet(&[], libc::AF_INET), None);
}

#[test]
// The table holds each word in the byte order of the machine; the
// texts below are those of a little-endian machine.
#[cfg(target_endian = "little")]
fn the_table_shows_only_listening_ports() {
    let at = |text: &str| -> SocketAddr { text.parse().unwrap_or(([0, 0, 0, 0], 0).into()) };
    let text = "  sl  local_address rem_address   st tx_queue rx_queue\n\
                    \x20  0: 0100007F:1538 00000000:0000 0A 00000000:00000000\n\
                    \x20  1: 0100007F:0CEA 0100007F:9C40 01 00000000:00000000\n\
                    \x20  2: 00000000:1F90 00000000:0000 0A 00000000:00000000\n";
    assert!(table_listens(text, at("127.0.0.1:5432")));
    // Another loopback address: the server on 127.0.0.1 does not take it.
    assert!(!table_listens(text, at("127.0.0.2:5432")));
    // An established connection is not a server.
    assert!(!table_listens(text, at("127.0.0.1:3306")));
    assert!(!table_listens(text, at("127.0.0.1:80")));
    // A server on 0.0.0.0 takes each IPv4 address and the mapped form.
    assert!(table_listens(text, at("127.0.0.9:8080")));
    assert!(table_listens(text, at("[::ffff:127.0.0.1]:8080")));
    // An IPv4 server does not take `::1`.
    assert!(!table_listens(text, at("[::1]:5432")));

    let v6 = "  sl  local_address                         remote_address                        st\n\
                  \x20  0: 00000000000000000000000001000000:2CAA 00000000000000000000000000000000:0000 0A\n\
                  \x20  1: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A\n";
    assert!(table_listens(v6, at("[::1]:11434")));
    // A server on `::1` does not take 127.0.0.1.
    assert!(!table_listens(v6, at("127.0.0.1:11434")));
    // A server on `::` takes both families.
    assert!(table_listens(v6, at("127.0.0.1:80")));
    assert!(table_listens(v6, at("[::1]:80")));
}

#[test]
fn our_own_listener_is_in_the_table() -> TestResult {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return Ok(()); // This machine cannot bind on the loopback.
    };
    let addr = listener.local_addr()?;
    assert!(child_listens(std::process::id(), addr));
    Ok(())
}

/// The tables of the host show a listener of this process, and not a
/// port that nothing serves.
#[test]
fn the_host_tables_show_a_listener_of_the_host() -> TestResult {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let open = listener.local_addr()?;
    let closed = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0")?;
        probe.local_addr()?
    };
    let mut tables = HostTables::default();
    assert!(tables.listens(open));
    assert!(!tables.listens(closed));
    Ok(())
}

/// A server that starts just after a read shows after the short age of
/// a miss, not after the full age of a read.
#[test]
fn a_new_server_of_the_host_shows_soon() -> TestResult {
    let free = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let mut tables = HostTables::default();
    assert!(!tables.listens(free));
    let Ok(_server) = std::net::TcpListener::bind(free) else {
        crate::test_support::limit(&format!("another process took the port {free}"));
        return Ok(());
    };
    std::thread::sleep(HOST_TABLE_MISS_AGE + Duration::from_millis(50));
    assert!(tables.listens(free), "the new server stays hidden");
    Ok(())
}

#[test]
fn a_server_of_the_child_has_priority() {
    let port = NonZeroU16::MIN.saturating_add(5431);
    let listed = LocalhostPorts::new([port]);
    let policy = |ports: &LocalhostPorts, port| PortPolicy::of(ports, port);
    assert_eq!(
        decide(policy(&listed, 5432), || true),
        LoopbackDecision::Child
    );
    assert_eq!(
        decide(policy(&listed, 5432), || false),
        LoopbackDecision::Host
    );
    assert_eq!(
        decide(policy(&listed, 5433), || false),
        LoopbackDecision::Refuse
    );
    assert_eq!(LoopbackDecision::Child.outcome(), None);
    assert_eq!(LoopbackDecision::Host.outcome(), Some(Outcome::Allowed));
    assert_eq!(LoopbackDecision::Refuse.outcome(), Some(Outcome::Denied));
    assert!(!LoopbackControl::Shared.is_active());
    let private = |ports| LoopbackControl::Private {
        ports,
        pent: Vec::new(),
    };
    assert!(!private(LocalhostPorts::default()).is_active());
    assert!(private(listed).is_active());
}

/// A new TCP socket. Return `None` when the machine cannot make one.
fn new_socket(domain: libc::c_int) -> Option<OwnedFd> {
    // SAFETY: socket(2) with integer arguments only.
    let raw = unsafe { libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    // SAFETY: `raw` is a new, open descriptor that nothing else owns.
    (raw >= 0).then(|| unsafe { OwnedFd::from_raw_fd(raw) })
}

/// The supervisor acts only on a new TCP socket. A connected socket, and
/// a socket with `IPV6_V6ONLY` for an IPv4-mapped address, keep the
/// answer of the kernel.
#[test]
fn only_a_new_tcp_socket_goes_to_the_host() -> TestResult {
    use std::os::fd::AsFd as _;
    let Some(fresh) = new_socket(libc::AF_INET) else {
        return Ok(());
    };
    let facts = SocketFacts::of(fresh.as_fd(), libc::AF_INET).ok_or("no facts")?;
    assert!(facts.tcp && facts.fresh && !facts.v6only, "{facts:?}");
    assert!(facts.takes(SocketAddr::from(([127, 0, 0, 1], 5432))));

    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return Ok(());
    };
    let connected = TcpStream::connect(listener.local_addr()?)?;
    let facts = SocketFacts::of(connected.as_fd(), libc::AF_INET).ok_or("no facts")?;
    assert!(!facts.fresh, "{facts:?}");
    assert!(!facts.takes(SocketAddr::from(([127, 0, 0, 1], 5432))));

    let Some(v6) = new_socket(libc::AF_INET6) else {
        return Ok(());
    };
    let one: libc::c_int = 1;
    // SAFETY: setsockopt(2) reads one `c_int` that lives until it returns.
    let ret = unsafe {
        libc::setsockopt(
            v6.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            std::ptr::from_ref(&one).cast::<libc::c_void>(),
            libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())?,
        )
    };
    assert_eq!(ret, 0);
    let facts = SocketFacts::of(v6.as_fd(), libc::AF_INET6).ok_or("no facts")?;
    assert!(facts.v6only, "{facts:?}");
    let mapped: SocketAddr = "[::ffff:127.0.0.1]:5432".parse()?;
    assert!(!facts.takes(mapped));
    assert!(facts.takes("[::1]:5432".parse()?));
    Ok(())
}

/// The supervisor connects on the host and the socket carries data.
#[test]
fn a_blocking_connection_to_the_host_completes() -> TestResult {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return Ok(());
    };
    let addr = listener.local_addr()?;
    let server = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            // A fake peer: the other side can be gone, and the test checks
            // what arrives, not this result.
            let _ = stream.write_all(b"HELLO");
        }
    });
    let conn = match connect_on_host(addr, FdFlags::default(), Duration::from_secs(5)) {
        Ok(conn) => conn,
        Err(e) => return Err(format!("connect failed with {e}").into()),
    };
    assert!(!conn.in_progress);
    let mut stream = TcpStream::from(conn.fd);
    let mut buf = [0u8; 5];
    stream.read_exact(&mut buf)?;
    assert_eq!(&buf, b"HELLO");
    server.join().map_err(|_| "the server thread failed")?;
    Ok(())
}

/// A non-blocking socket gets the socket at once and keeps
/// `O_NONBLOCK`.
#[test]
fn a_non_blocking_connection_keeps_its_flag() -> TestResult {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return Ok(());
    };
    let addr = listener.local_addr()?;
    let flags = FdFlags {
        nonblock: true,
        cloexec: true,
    };
    let conn = match connect_on_host(addr, flags, Duration::from_secs(5)) {
        Ok(conn) => conn,
        Err(e) => return Err(format!("connect failed with {e}").into()),
    };
    // SAFETY: fcntl(2) reads the flags of an open descriptor.
    let status = unsafe { libc::fcntl(conn.fd.as_raw_fd(), libc::F_GETFL) };
    assert!(status & libc::O_NONBLOCK != 0, "{status:o}");
    drop(listener);
    Ok(())
}

/// A port with no server gives the error of the kernel.
#[test]
fn a_closed_port_is_refused() -> TestResult {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return Ok(());
    };
    let addr = listener.local_addr()?;
    drop(listener);
    let result = connect_on_host(addr, FdFlags::default(), Duration::from_secs(5));
    assert_eq!(result.err(), Some(libc::ECONNREFUSED));
    Ok(())
}
