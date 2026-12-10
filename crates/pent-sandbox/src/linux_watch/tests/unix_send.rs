//! The end-to-end tests of the control of an addressed send to a Unix
//! socket, and of the abstract names.

use super::*;

/// A `sendto` to a socket that the allowlist names arrives: the
/// supervisor sends the payload itself.
#[test]
#[serial]
fn sendto_a_socket_on_the_list_arrives() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let sock = s.dir.join("notify.sock");
    let server = std::os::unix::net::UnixDatagram::bind(&sock)?;
    server.set_read_timeout(Some(Duration::from_secs(10)))?;
    let Some((config, py)) = python_sandbox(&s, vec![sock.clone()]) else {
        return Ok(());
    };
    let script = sendto_script(&format!("{:?}", sock.to_string_lossy()));
    let text = run_probe(&s, &config, &py, &script)?;
    assert_eq!(text, "OK 4", "{text}");
    let mut buf = [0u8; 8];
    let n = server.recv(&mut buf)?;
    assert_eq!(buf.get(..n), Some(b"PING".as_slice()));
    Ok(())
}

/// A `sendto` to a socket that the allowlist does not name gets
/// `EACCES`, and the message does not arrive. A datagram needs no
/// `connect`, so the control of `connect` alone would miss it.
#[test]
#[serial]
fn sendto_outside_the_list_gets_eacces() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let allowed = s.dir.join("allowed.sock");
    let denied = s.dir.join("denied.sock");
    let _keep = std::os::unix::net::UnixDatagram::bind(&allowed)?;
    let victim = std::os::unix::net::UnixDatagram::bind(&denied)?;
    victim.set_read_timeout(Some(Duration::from_millis(200)))?;
    let Some((config, py)) = python_sandbox(&s, vec![allowed]) else {
        return Ok(());
    };
    let script = sendto_script(&format!("{:?}", denied.to_string_lossy()));
    let text = run_probe(&s, &config, &py, &script)?;
    assert_eq!(text, format!("ERR {}", libc::EACCES), "{text}");
    let mut buf = [0u8; 8];
    assert!(
        victim.recv(&mut buf).is_err(),
        "the victim socket got a message"
    );
    Ok(())
}

/// `sendmsg` takes the same way as `sendto`: the address is in the
/// `struct msghdr`, and a path outside the list gets `EACCES`.
#[test]
#[serial]
fn sendmsg_outside_the_list_gets_eacces() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let allowed = s.dir.join("allowed.sock");
    let denied = s.dir.join("denied.sock");
    let _keep = std::os::unix::net::UnixDatagram::bind(&allowed)?;
    let victim = std::os::unix::net::UnixDatagram::bind(&denied)?;
    victim.set_read_timeout(Some(Duration::from_millis(200)))?;
    let Some((config, py)) = python_sandbox(&s, vec![allowed.clone()]) else {
        return Ok(());
    };
    // `sendmsg` of python takes a list of buffers, so the message has
    // two `iovec` entries.
    let script = format!(
        "import socket, sys\n\
             out = open(sys.argv[1], 'w')\n\
             s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)\n\
             def send(path):\n\
             \x20   return s.sendmsg([b'PI', b'NG'], [], 0, path)\n\
             try:\n\
             \x20   out.write('ALLOWED %d ' % send({allowed:?}))\n\
             except OSError as e:\n\
             \x20   out.write('ALLOWED ERR %d ' % (e.errno or 0))\n\
             try:\n\
             \x20   out.write('DENIED %d' % send({denied:?}))\n\
             except OSError as e:\n\
             \x20   out.write('DENIED ERR %d' % (e.errno or 0))\n\
             out.close()\n",
        allowed = allowed.to_string_lossy(),
        denied = denied.to_string_lossy(),
    );
    let text = run_probe(&s, &config, &py, &script)?;
    assert_eq!(
        text,
        format!("ALLOWED 4 DENIED ERR {}", libc::EACCES),
        "{text}"
    );
    let mut buf = [0u8; 8];
    assert!(
        victim.recv(&mut buf).is_err(),
        "the victim socket got a message"
    );
    Ok(())
}

/// Without a network namespace of its own the child shares the
/// abstract names of the host, so each abstract address is refused.
/// The `setup` configuration has `--network unrestricted`.
#[test]
#[serial]
fn an_abstract_address_is_refused_without_a_network_namespace() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let Some((config, py)) = python_sandbox(&s, Vec::new()) else {
        return Ok(());
    };
    assert_eq!(config.network, crate::NetworkMode::Unrestricted);
    let script = probe_script("SOCK_STREAM", "'\\0pent-test-abstract'");
    let text = run_probe(&s, &config, &py, &script)?;
    assert_eq!(text, format!("ERR {}", libc::EACCES), "{text}");
    let script = sendto_script("'\\0pent-test-abstract'");
    let text = run_probe(&s, &config, &py, &script)?;
    assert_eq!(text, format!("ERR {}", libc::EACCES), "{text}");
    Ok(())
}

/// With its own network namespace the child reaches its own abstract
/// socket, with `connect` and with `sendto`. The names of the host are
/// not in that namespace.
#[test]
#[serial]
fn an_abstract_address_works_in_a_private_network_namespace() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let Some((mut config, py)) = python_sandbox(&s, Vec::new()) else {
        return Ok(());
    };
    config.network = crate::NetworkMode::LocalhostOnly;
    let script = "import socket, sys, threading\n\
             out = open(sys.argv[1], 'w')\n\
             name = '\\0pent-own-abstract'\n\
             srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n\
             srv.bind(name); srv.listen(1)\n\
             def serve():\n\
             \x20   c, _ = srv.accept(); c.sendall(b'OWN'); c.close()\n\
             threading.Thread(target=serve, daemon=True).start()\n\
             c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n\
             c.settimeout(5)\n\
             try:\n\
             \x20   c.connect(name)\n\
             \x20   out.write('CONNECT ' + repr(c.recv(8)) + ' ')\n\
             except OSError as e:\n\
             \x20   out.write('CONNECT ERR %d ' % (e.errno or 0))\n\
             d = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)\n\
             d.bind('\\0pent-own-dgram-peer')\n\
             peer = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)\n\
             peer.settimeout(5)\n\
             try:\n\
             \x20   peer.sendto(b'PING', '\\0pent-own-dgram-peer')\n\
             \x20   out.write('SENDTO ' + repr(d.recv(8)))\n\
             except OSError as e:\n\
             \x20   out.write('SENDTO ERR %d' % (e.errno or 0))\n\
             out.close()\n";
    let text = run_probe(&s, &config, &py, script)?;
    assert_eq!(text, "CONNECT b'OWN' SENDTO b'PING'", "{text}");
    Ok(())
}
