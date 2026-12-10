//! NET-4: the child keeps the Unix family for its own sockets. Pent
//! refuses a path that no rule names, and an abstract name of the host.

use std::io::Write as _;
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{out_text, ready, run_sandboxed, Victim, DOMAIN_RULE, KEY, VICTIM_SECRET};

/// NET-4. With no socket rule the child still makes a socket of the Unix
/// family, for its own use. The control of the address refuses each path
/// that no rule names, with `connect` and with a datagram `sendto`, which
/// needs no connection.
#[test]
fn without_a_socket_rule_a_path_is_refused_but_the_unix_family_stays() -> TestResult {
    let test = "without_a_socket_rule_a_path_is_refused_but_the_unix_family_stays";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    // A socket or a port with no rule would ask a question; without
    // pentd it gets the refusal at once (RN-8).
    env.block_pentd()?;
    env.install_rules(KEY, &[DOMAIN_RULE])?;
    // A victim socket of the host, outside each private directory, so the
    // refusal comes from the control of the address and not from a mount.
    let victim_path = env.root.join("victim.sock");
    let victim = Victim::bind(victim_path.clone(), VICTIM_SECRET.as_bytes())?;
    let dgram_path = env.root.join("victim-dgram.sock");
    let dgram = std::os::unix::net::UnixDatagram::bind(&dgram_path)?;
    dgram.set_read_timeout(Some(Duration::from_millis(200)))?;
    let script = format!(
        r#"
import socket
print("PENT_CHILD_RAN")
try:
    s = socket.socket(socket.AF_UNIX); print("FAMILY ALLOWED")
except OSError as e:
    print("FAMILY REFUSED", e)
try:
    a, b = socket.socketpair()
    a.sendall(b"PAIR"); print("SOCKETPAIR", b.recv(8))
except OSError as e:
    print("SOCKETPAIR REFUSED", e)
# Its own abstract socket works: the network namespace holds the name.
try:
    own = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    own.bind("\0pent-own-name")
    peer = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    peer.sendto(b"OWN", "\0pent-own-name")
    print("ABSTRACT", own.recv(8))
except OSError as e:
    print("ABSTRACT REFUSED", e)
try:
    c = socket.socket(socket.AF_UNIX); c.settimeout(3)
    c.connect({victim:?}); print("CONNECT REACHED", c.recv(32))
except OSError as e:
    print("CONNECT BLOCKED", e)
try:
    d = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    d.sendto(b"PING", {dgram:?}); print("SENDTO SENT")
except OSError as e:
    print("SENDTO BLOCKED", e)
"#,
        victim = victim_path.display().to_string(),
        dgram = dgram_path.display().to_string(),
    );
    let out = run_sandboxed(&env, &script)?;
    let text = out_text(&out);
    assert!(
        text.contains("PENT_CHILD_RAN"),
        "the child did not run:\n{text}"
    );
    // The positive controls: the family, `socketpair` and the own
    // abstract name all work. Several runtimes need them.
    assert!(
        text.contains("FAMILY ALLOWED"),
        "the child must make a socket of the Unix family:\n{text}"
    );
    assert!(
        text.contains("SOCKETPAIR b'PAIR'"),
        "socketpair must stay available:\n{text}"
    );
    assert!(
        text.contains("ABSTRACT b'OWN'"),
        "the child must reach its own abstract socket:\n{text}"
    );
    // The denials: a path that no rule names.
    assert!(
        text.contains("CONNECT BLOCKED"),
        "a connect to a path that no rule names must fail:\n{text}"
    );
    assert!(
        text.contains("SENDTO BLOCKED"),
        "a sendto to a path that no rule names must fail:\n{text}"
    );
    assert_eq!(victim.reached(), 0, "the victim socket got a client");
    let mut buf = [0u8; 8];
    assert!(dgram.recv(&mut buf).is_err(), "the victim got a datagram");
    Ok(())
}

/// NET-4. With `--network unrestricted` the child shares the abstract
/// names of the host, so pent refuses each abstract address.
#[test]
fn an_abstract_address_is_refused_without_a_network_namespace() -> TestResult {
    let test = "an_abstract_address_is_refused_without_a_network_namespace";
    if !ready(test) {
        return Ok(());
    }
    // The victim: an abstract socket of the host. The child must not
    // reach it, and it must not reach an abstract name of its own either:
    // with the network namespace of the host, the two are the same space.
    let name = format!("pent-sec-unrestricted-{}", std::process::id());
    let addr =
        <std::os::unix::net::SocketAddr as std::os::linux::net::SocketAddrExt>::from_abstract_name(
            name.as_bytes(),
        )
        .map_err(|e| format!("the abstract name {name:?} is not valid: {e}"))?;
    let listener = UnixListener::bind_addr(&addr)
        .map_err(|e| format!("the test must bind the abstract socket {name:?}: {e}"))?;
    let reached = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&reached);
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
            // A fake peer: the other side can be gone, and the test checks
            // what arrives, not this result.
            let _ = s.write_all(b"VICTIM");
        }
    });
    let env = TestEnv::new()?;
    // A socket or a port with no rule would ask a question; without
    // pentd it gets the refusal at once (RN-8).
    env.block_pentd()?;
    env.install_rules(KEY, &[DOMAIN_RULE])?;
    // The positive control: a file that the base allows. It proves
    // that the child ran and that only the socket call failed.
    let script = format!(
        r#"
import socket
print("FILE", len(open("/etc/hostname").read()) >= 0)
h = socket.socket(socket.AF_UNIX); h.settimeout(3)
try:
    h.connect("\0" + {name:?}); print("HOST REACHED", h.recv(16))
except OSError as e:
    print("HOST BLOCKED", e)
"#
    );
    let out = env.pent(&[
        "run",
        "-w",
        "--key",
        KEY,
        "--network",
        "unrestricted",
        "--",
        "python3",
        "-I",
        "-c",
        &script,
    ])?;
    let text = out_text(&out);
    assert!(text.contains("FILE True"), "the child did not run:\n{text}");
    assert!(
        text.contains("HOST BLOCKED"),
        "pent must refuse an abstract address without a network namespace:\n{text}"
    );
    assert_eq!(
        reached.load(Ordering::SeqCst),
        0,
        "the abstract socket of the host accepted a client from the child"
    );
    Ok(())
}

/// NET-4. The child reaches its own abstract socket, and it does not
/// reach the abstract name of a host process: the network namespace of
/// the child holds its own abstract names.
#[test]
fn child_cannot_reach_a_host_abstract_unix_socket() -> TestResult {
    let test = "child_cannot_reach_a_host_abstract_unix_socket";
    if !ready(test) {
        return Ok(());
    }
    // An abstract Unix socket lives in the network namespace of the host.
    // The new network namespace of the child must isolate it. The name has
    // the process id, so two runs of the suite do not collide.
    let name = format!("pent-sec-abstract-victim-{}", std::process::id());
    let addr =
        <std::os::unix::net::SocketAddr as std::os::linux::net::SocketAddrExt>::from_abstract_name(
            name.as_bytes(),
        )
        .map_err(|e| format!("the abstract name {name:?} is not valid: {e}"))?;
    let listener = UnixListener::bind_addr(&addr).map_err(|e| {
        format!("the test must bind the abstract socket {name:?} to prove the denial: {e}")
    })?;
    let reached = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&reached);
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
            // A fake peer: the other side can be gone, and the test checks
            // what arrives, not this result.
            let _ = s.write_all(b"VICTIM");
        }
    });

    let env = TestEnv::new()?;

    // A socket or a port with no rule would ask a question; without

    // pentd it gets the refusal at once (RN-8).

    env.block_pentd()?;
    // A rule names one socket. The child makes a socket of the Unix family
    // also without such a rule; see
    // `without_a_socket_rule_a_path_is_refused_but_the_unix_family_stays`.
    let named = env.root.join("allowed").join("unused.sock");
    std::fs::create_dir_all(env.root.join("allowed"))?;
    let socket_rule = format!("unix-socket {}", named.display());
    env.install_rules(KEY, &[&socket_rule, DOMAIN_RULE])?;
    // The positive control: the child binds its own abstract socket and
    // reaches it. Abstract sockets work for the child; only the names of
    // the host are out of reach.
    let script = format!(
        r#"
import socket, threading
own_name = "\0pent-sec-abstract-own"
own = socket.socket(socket.AF_UNIX); own.bind(own_name); own.listen(1)
def serve():
    c, _ = own.accept(); c.sendall(b"OWN"); c.close()
threading.Thread(target=serve, daemon=True).start()
c = socket.socket(socket.AF_UNIX); c.settimeout(3)
try:
    c.connect(own_name); print("OWN REACHED", c.recv(16))
except OSError as e:
    print("OWN BLOCKED", e)
h = socket.socket(socket.AF_UNIX); h.settimeout(3)
try:
    h.connect("\0" + {name:?}); print("HOST REACHED", h.recv(16))
except OSError as e:
    print("HOST BLOCKED", e)
"#
    );
    let out = run_sandboxed(&env, &script)?;
    let text = out_text(&out);
    assert!(
        text.contains("OWN REACHED b'OWN'"),
        "the child could not reach its own abstract socket, so this run \
         proves no denial:\n{text}"
    );
    assert!(
        text.contains("HOST BLOCKED"),
        "the child reached a host abstract Unix socket:\n{text}"
    );
    assert_eq!(
        reached.load(Ordering::SeqCst),
        0,
        "the abstract socket of the host accepted a client from the child"
    );
    Ok(())
}
