//! The end-to-end tests of the control of `connect(2)` to a Unix socket.

use super::*;

// ── The control of the Unix socket connections ─────────────────────────

/// The child reaches a socket that the allowlist names: the supervisor
/// makes the connection and gives the connected socket to the child.
#[test]
#[serial]
fn unix_connect_to_a_socket_on_the_list_works() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let sock = s.dir.join("allowed.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock)?;
    let server = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4];
            // A fake peer: the other side can be gone, and the test checks
            // what arrives, not this result.
            let _ = std::io::Read::read_exact(&mut stream, &mut buf);
            let _ = std::io::Write::write_all(&mut stream, b"PONG");
        }
    });
    let Some((config, py)) = python_sandbox(&s, vec![sock.clone()]) else {
        return Ok(());
    };
    let script = probe_script("SOCK_STREAM", &format!("{:?}", sock.to_string_lossy()));
    let text = run_probe(&s, &config, &py, &script)?;
    server.join().map_err(|_| "the server thread failed")?;
    assert!(text.contains("PONG"), "{text}");
    Ok(())
}

/// A socket that the allowlist does not name gets EACCES.
#[test]
#[serial]
fn unix_connect_outside_the_list_gets_eacces() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let allowed = s.dir.join("allowed.sock");
    let denied = s.dir.join("denied.sock");
    let _keep = std::os::unix::net::UnixListener::bind(&allowed)?;
    let victim = std::os::unix::net::UnixListener::bind(&denied)?;
    let server = std::thread::spawn(move || {
        // The child must not reach this socket. The accept ends with
        // the connection of the test below.
        if let Ok((mut stream, _)) = victim.accept() {
            // A fake peer: the other side can be gone, and the test checks
            // what arrives, not this result.
            let _ = std::io::Write::write_all(&mut stream, b"SECRET");
        }
    });
    let Some((config, py)) = python_sandbox(&s, vec![allowed]) else {
        return Ok(());
    };
    let script = probe_script("SOCK_STREAM", &format!("{:?}", denied.to_string_lossy()));
    let text = run_probe(&s, &config, &py, &script)?;
    assert_eq!(text, format!("ERR {}", libc::EACCES), "{text}");
    drop(std::os::unix::net::UnixStream::connect(&denied));
    server.join().map_err(|_| "the server thread failed")?;
    Ok(())
}

/// An abstract address is refused when the child has no network
/// namespace of its own: the names of the host are then in reach. The
/// `setup` configuration has `--network unrestricted`.
#[test]
#[serial]
fn unix_connect_to_an_abstract_name_is_refused() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let allowed = s.dir.join("allowed.sock");
    let _keep = std::os::unix::net::UnixListener::bind(&allowed)?;
    let Some((config, py)) = python_sandbox(&s, vec![allowed]) else {
        return Ok(());
    };
    let script = probe_script("SOCK_STREAM", "'\\0pent-test-abstract'");
    let text = run_probe(&s, &config, &py, &script)?;
    assert_eq!(text, format!("ERR {}", libc::EACCES), "{text}");
    Ok(())
}

/// A datagram socket on the list works too: the supervisor reads the
/// kind of the socket of the child and makes a socket of that kind.
#[test]
#[serial]
fn unix_connect_works_for_a_datagram_socket() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let sock = s.dir.join("dgram.sock");
    let server = std::os::unix::net::UnixDatagram::bind(&sock)?;
    server.set_read_timeout(Some(Duration::from_secs(10)))?;
    let Some((config, py)) = python_sandbox(&s, vec![sock.clone()]) else {
        return Ok(());
    };
    let script = probe_script("SOCK_DGRAM", &format!("{:?}", sock.to_string_lossy()));
    let text = run_probe(&s, &config, &py, &script)?;
    let mut buf = [0u8; 8];
    let n = server.recv(&mut buf)?;
    assert_eq!(buf.get(..n), Some(b"PING".as_slice()), "{text}");
    Ok(())
}

/// A connection to a TCP address keeps its way: the supervisor answers
/// `CONTINUE` for an address family that is not `AF_UNIX`.
#[test]
#[serial]
fn a_tcp_connect_is_not_affected() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let server = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            // A fake peer: the other side can be gone, and the test checks
            // what arrives, not this result.
            let _ = std::io::Write::write_all(&mut stream, b"TCPOK");
        }
    });
    let Some((config, py)) = python_sandbox(&s, Vec::new()) else {
        return Ok(());
    };
    let script = format!(
        "import socket, sys\n\
             out = open(sys.argv[1], 'w')\n\
             try:\n\
             \x20   s = socket.create_connection(('127.0.0.1', {port}), 5)\n\
             \x20   out.write('OK ' + repr(s.recv(32)))\n\
             except OSError as e:\n\
             \x20   out.write('ERR %d' % (e.errno or 0))\n\
             out.close()\n"
    );
    let text = run_probe(&s, &config, &py, &script)?;
    server.join().map_err(|_| "the server thread failed")?;
    assert!(text.contains("TCPOK"), "{text}");
    Ok(())
}

/// With an empty allowlist the child still makes a Unix socket: the
/// control of the address decides what it reaches, and every path gets
/// `EACCES`. `socketpair` keeps working too.
#[test]
#[serial]
fn an_empty_list_permits_the_family_and_refuses_each_path() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let sock = s.dir.join("victim.sock");
    let _keep = std::os::unix::net::UnixListener::bind(&sock)?;
    let Some((config, py)) = python_sandbox(&s, Vec::new()) else {
        return Ok(());
    };
    let script = probe_script("SOCK_STREAM", &format!("{:?}", sock.to_string_lossy()));
    let text = run_probe(&s, &config, &py, &script)?;
    assert_eq!(text, format!("ERR {}", libc::EACCES), "{text}");
    let pair = "import socket, sys\n\
                    out = open(sys.argv[1], 'w')\n\
                    a, b = socket.socketpair()\n\
                    a.sendall(b'PAIR')\n\
                    c = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)\n\
                    out.write(repr(b.recv(8)) + ' FAMILY OK')\n\
                    out.close()\n";
    let text = run_probe(&s, &config, &py, pair)?;
    assert!(text.contains("PAIR"), "{text}");
    assert!(text.contains("FAMILY OK"), "{text}");
    Ok(())
}
