//! A named socket works, and the descriptor of the child keeps its
//! number, its kind and its flags.

use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{
    assert_allowed, assert_ran, install_socket_rules, ready, run, Server, ALLOWED_BANNER, RAN,
};

// ── Property 1: a named socket works, with its kind and its flags ──────────

/// A connection to a socket that a rule allows works, and the
/// descriptor that the child gets keeps the number, the kind, `O_NONBLOCK`
/// and `FD_CLOEXEC` that the child asked for.
#[test]
fn a_named_socket_works_and_keeps_the_kind_and_the_flags() -> TestResult {
    let test = "a_named_socket_works_and_keeps_the_kind_and_the_flags";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let stream = Server::bind(env.root.join("stream.sock"), ALLOWED_BANNER)?;
    let dgram_path = env.root.join("dgram.sock");
    let dgram = UnixDatagram::bind(&dgram_path)?;
    let got = Arc::new(AtomicUsize::new(0));
    {
        let got = Arc::clone(&got);
        std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            while let Ok(n) = dgram.recv(&mut buf) {
                if buf.get(..n) == Some(b"PENT_DGRAM".as_slice()) {
                    got.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
    }
    install_socket_rules(&env, &[&stream.path, &dgram_path])?;
    let script = format!(
        "import socket, os, fcntl\n\
         print('{RAN}')\n\
         def probe(tag, nonblock, cloexec):\n\
         \x20   s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n\
         \x20   s.setblocking(not nonblock)\n\
         \x20   s.set_inheritable(not cloexec)\n\
         \x20   want = s.fileno()\n\
         \x20   s.connect({stream:?})\n\
         \x20   fl = fcntl.fcntl(s.fileno(), fcntl.F_GETFL)\n\
         \x20   fd = fcntl.fcntl(s.fileno(), fcntl.F_GETFD)\n\
         \x20   print(tag,\n\
         \x20         'samefd', s.fileno() == want,\n\
         \x20         'type', s.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE),\n\
         \x20         'nonblock', bool(fl & os.O_NONBLOCK) == nonblock,\n\
         \x20         'cloexec', bool(fd & fcntl.FD_CLOEXEC) == cloexec)\n\
         \x20   s.settimeout(5)\n\
         \x20   print(tag, 'data', s.recv(64).decode())\n\
         probe('BLOCKING', False, True)\n\
         probe('NONBLOCK', True, True)\n\
         probe('INHERIT', False, False)\n\
         d = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)\n\
         d.connect({dgram:?})\n\
         print('DGRAM type', d.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE))\n\
         d.send(b'PENT_DGRAM')\n",
        stream = stream.text(),
        dgram = dgram_path.display().to_string(),
    );
    let out = run(&env, &script)?;
    let all = assert_ran(&out);
    assert_allowed(&all, "the socket that a rule allows");
    for tag in ["BLOCKING", "NONBLOCK", "INHERIT"] {
        let line = all
            .lines()
            .find(|l| l.starts_with(&format!("{tag} samefd")))
            .ok_or_else(|| format!("no result for {tag}:\n{all}"))?;
        assert_eq!(
            line,
            format!("{tag} samefd True type 1 nonblock True cloexec True"),
            "the descriptor of {tag} lost a property:\n{all}"
        );
    }
    assert!(
        all.contains("DGRAM type 2"),
        "the supervisor did not make a datagram socket:\n{all}"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while got.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        got.load(Ordering::SeqCst),
        1,
        "the datagram of the child did not reach the server:\n{all}"
    );
    Ok(())
}

/// The peer of the new descriptor is pent, not the child.
/// `docs/security/linux-sandbox.md` names this limit under LS-1.
#[test]
fn the_server_sees_pent_as_the_peer_not_the_child() -> TestResult {
    let test = "the_server_sees_pent_as_the_peer_not_the_child";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let server = Server::bind(env.root.join("allowed.sock"), ALLOWED_BANNER)?;
    install_socket_rules(&env, &[&server.path])?;
    let script = format!(
        "import socket\n\
         print('{RAN}')\n\
         s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(5)\n\
         s.connect({p:?})\n\
         print('DATA', s.recv(64).decode())\n",
        p = server.text()
    );
    let out = run(&env, &script)?;
    let all = assert_ran(&out);
    assert_allowed(&all, "the socket that a rule allows");
    let pid = server.peer.load(Ordering::SeqCst);
    assert!(pid > 0, "the server read no peer credentials:\n{all}");
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
    assert!(
        comm.trim() == "pent" || comm.is_empty(),
        "the peer of the server is {comm:?}, not pent (pid {pid}):\n{all}"
    );
    Ok(())
}
