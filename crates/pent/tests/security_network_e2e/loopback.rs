//! The loopback of the host: the child reaches only a port that a rule
//! lists, and a slow port does not stop the other connections.

use std::io::Write as _;
use std::net::TcpListener;
use std::sync::mpsc;
use std::time::Duration;

use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{out_text, ready, run_sandboxed, DOMAIN_RULE, KEY};

#[test]
fn child_cannot_reach_a_host_loopback_service() -> TestResult {
    let test = "child_cannot_reach_a_host_loopback_service";
    if !ready(test) {
        return Ok(());
    }
    // A victim TCP server on the host loopback. The child in its own
    // network namespace must not reach it.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let (tx, rx) = mpsc::channel::<bool>();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            // A fake peer: the other side can be gone, and the test checks
            // what arrives, not this result.
            let _ = s.write_all(b"VICTIM");
            let _ = tx.send(true);
        }
    });

    let env = TestEnv::new()?;

    // A socket or a port with no rule would ask a question; without

    // pentd it gets the refusal at once (RN-8).

    env.block_pentd()?;
    env.install_rules(KEY, &[DOMAIN_RULE])?;
    // The positive control: the child starts its own server on its own
    // loopback and reaches it. Loopback works in the namespace of the
    // child; only the loopback of the host is out of reach.
    let script = format!(
        r#"
import socket, threading
own = socket.socket(); own.bind(("127.0.0.1", 0)); own.listen(1)
own_port = own.getsockname()[1]
def serve():
    c, _ = own.accept(); c.sendall(b"OWN"); c.close()
threading.Thread(target=serve, daemon=True).start()
c = socket.socket(); c.settimeout(3)
try:
    c.connect(("127.0.0.1", own_port)); print("OWN REACHED", c.recv(16))
except OSError as e:
    print("OWN BLOCKED", e)
h = socket.socket(); h.settimeout(3)
try:
    h.connect(("127.0.0.1", {port})); print("HOST REACHED", h.recv(16))
except OSError as e:
    print("HOST BLOCKED", e)
"#
    );
    let out = run_sandboxed(&env, &script)?;
    let text = out_text(&out);
    assert!(
        text.contains("OWN REACHED b'OWN'"),
        "the child could not reach its own loopback, so this run proves \
         no denial:\n{text}"
    );
    assert!(
        text.contains("HOST BLOCKED"),
        "the child reached host loopback:\n{text}"
    );
    assert!(
        rx.recv_timeout(Duration::from_millis(200)).is_err(),
        "the victim accepted a connection from the child"
    );
    Ok(())
}

/// A TCP server on the loopback of the host that sends `banner` to each
/// client. The receiver gets one message for each client.
fn host_server(banner: &'static [u8]) -> std::io::Result<(u16, mpsc::Receiver<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let (tx, rx) = mpsc::channel::<()>();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            // A fake peer: the other side can be gone, and the test checks
            // what arrives, not this result.
            let _ = s.write_all(banner);
            let _ = tx.send(());
        }
    });
    Ok((port, rx))
}

/// The python script that tries the loopback of the host on `open` (with a
/// blocking and a non-blocking socket) and on `closed`, and connects to a
/// server of its own as the positive control.
fn localhost_probe_script(open: u16, closed: u16) -> String {
    format!(
        r#"
import select, socket, threading, time
own = socket.socket(); own.bind(("127.0.0.1", 0)); own.listen(1)
own_port = own.getsockname()[1]
def serve():
    c, _ = own.accept(); c.sendall(b"OWN"); c.close()
threading.Thread(target=serve, daemon=True).start()
c = socket.socket(); c.settimeout(3)
try:
    c.connect(("127.0.0.1", own_port)); print("OWN REACHED", c.recv(16))
except OSError as e:
    print("OWN BLOCKED", e)
for label, port in (("OPEN", {open}), ("CLOSED", {closed})):
    h = socket.socket(); h.settimeout(3)
    try:
        h.connect(("127.0.0.1", port)); print(label, "REACHED", h.recv(16))
    except OSError as e:
        print(label, "BLOCKED", e)
n = socket.socket(); n.setblocking(False)
code = n.connect_ex(("127.0.0.1", {open}))
select.select([], [n], [], 3)
err = n.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
n.settimeout(3)
try:
    print("NONBLOCK", code in (0, 115), err, n.recv(16))
except OSError as e:
    print("NONBLOCK BLOCKED", code, err, e)
# A client that calls connect() again until the socket is connected must
# keep its first connection (EALREADY, then EISCONN).
r = socket.socket(); r.setblocking(False)
codes = [r.connect_ex(("127.0.0.1", {open}))]
deadline = time.monotonic() + 3
while codes[-1] not in (0, 106) and time.monotonic() < deadline:
    time.sleep(0.01); codes.append(r.connect_ex(("127.0.0.1", {open})))
r.setblocking(True); r.settimeout(3)
try:
    print("RETRY", codes[-1] in (0, 106), r.recv(16))
except OSError as e:
    print("RETRY BLOCKED", codes[-5:], e)
"#
    )
}

/// A port of a localhost rule (or of `--localhost`) on the loopback of the
/// host is reachable from the namespace of the child, with a blocking and
/// with a non-blocking socket. Another port of the host stays out of reach,
/// and a server of the child itself still works. This holds with the proxy
/// (a domain rule) and without it (no domain rule).
#[test]
fn a_listed_localhost_port_reaches_the_host_and_no_other_port() -> TestResult {
    let test = "a_listed_localhost_port_reaches_the_host_and_no_other_port";
    if !ready(test) {
        return Ok(());
    }
    let (open, open_rx) = host_server(b"HOSTOPEN")?;
    let (closed, closed_rx) = host_server(b"VICTIM")?;
    let script = localhost_probe_script(open, closed);

    let env = TestEnv::new()?;

    // A socket or a port with no rule would ask a question; without

    // pentd it gets the refusal at once (RN-8).

    env.block_pentd()?;
    let port_rule = format!("localhost {open}");
    let cases: [(&str, Vec<&str>, Vec<String>); 3] = [
        ("no domains", vec![&port_rule], vec![]),
        ("with domains", vec![DOMAIN_RULE, &port_rule], vec![]),
        (
            "the flag",
            vec![DOMAIN_RULE],
            vec!["--localhost".to_string(), open.to_string()],
        ),
    ];
    for (case, rules, flags) in cases {
        env.install_rules(KEY, &rules)?;
        let mut args: Vec<&str> = vec!["run", "-w", "--key", KEY];
        args.extend(flags.iter().map(String::as_str));
        args.extend(["--", "python3", "-I", "-c", &script]);
        let out = env.pent(&args)?;
        let text = out_text(&out);
        // Without domains the network is blocked, and the child has no
        // loopback of its own. The port of the host still works.
        assert!(
            case == "no domains" || text.contains("OWN REACHED b'OWN'"),
            "{case}: the child could not reach its own loopback:\n{text}"
        );
        assert!(
            text.contains("OPEN REACHED b'HOSTOPEN'"),
            "{case}: the listed port did not reach the host:\n{text}"
        );
        assert!(
            text.contains("NONBLOCK True 0 b'HOSTOPEN'"),
            "{case}: a non-blocking connection to the listed port failed:\n{text}"
        );
        assert!(
            text.contains("RETRY True b'HOSTOPEN'"),
            "{case}: a second connect() broke the connection:\n{text}"
        );
        assert!(
            text.contains("CLOSED BLOCKED"),
            "{case}: the child reached a port that no rule lists:\n{text}"
        );
        assert!(
            text.contains(&format!("port {open}")),
            "{case}: the status line must name the port:\n{text}"
        );
        assert!(
            open_rx.recv_timeout(Duration::from_secs(1)).is_ok(),
            "{case}: the server of the listed port saw no client"
        );
        while open_rx.try_recv().is_ok() {}
    }
    assert!(
        closed_rx.recv_timeout(Duration::from_millis(200)).is_err(),
        "the victim accepted a connection from the child"
    );

    // An explicit `--network blocked` closes the ports of the rules too.
    env.install_rules(KEY, &[&port_rule])?;
    let out = env.pent(&[
        "run",
        "-w",
        "--network",
        "blocked",
        "--key",
        KEY,
        "--",
        "python3",
        "-I",
        "-c",
        &script,
    ])?;
    let text = out_text(&out);
    assert!(text.contains("OPEN BLOCKED"), "{text}");
    assert!(
        text.contains("the localhost rules have no effect"),
        "{text}"
    );
    assert!(
        open_rx.recv_timeout(Duration::from_millis(200)).is_err(),
        "--network blocked must close the listed port"
    );
    Ok(())
}

/// A host service that does not take a connection must not stop the other
/// connections of the sandbox. The supervisor waits for a slow blocking
/// connection on a thread of its own.
///
/// The slow service is a listener whose queue is full: the kernel drops each
/// new SYN, so a blocking `connect(2)` waits. In the same run another thread
/// of the child connects to an open port, and that connection must not wait
/// for the first one.
#[test]
fn a_slow_host_port_does_not_stop_other_connections() -> TestResult {
    let test = "a_slow_host_port_does_not_stop_other_connections";
    if !ready(test) {
        return Ok(());
    }
    let (open, _open_rx) = host_server(b"HOSTOPEN")?;
    // A queue of length 1 that nobody takes from, filled by two clients.
    let slow = full_queue_listener()?;
    let slow_port = slow.port;
    let env = TestEnv::new()?;
    // A socket or a port with no rule would ask a question; without
    // pentd it gets the refusal at once (RN-8).
    env.block_pentd()?;
    env.install_rules(
        KEY,
        &[
            DOMAIN_RULE,
            &format!("localhost {open}"),
            &format!("localhost {slow_port}"),
        ],
    )?;
    let script = format!(
        r#"
import socket, threading, time
def slow():
    s = socket.socket()
    try:
        s.connect(("127.0.0.1", {slow_port})); print("SLOW CONNECTED")
    except OSError as e:
        print("SLOW FAILED", e)
t = threading.Thread(target=slow); t.start()
time.sleep(0.3)
start = time.monotonic()
h = socket.socket(); h.settimeout(10)
h.connect(("127.0.0.1", {open})); data = h.recv(16)
print("OPEN AFTER %.2f" % (time.monotonic() - start), data)
t.join()
"#
    );
    let out = env.pent(&[
        "run", "-w", "--key", KEY, "--", "python3", "-I", "-c", &script,
    ])?;
    let text = out_text(&out);
    let after: f64 = text
        .lines()
        .find_map(|l| l.strip_prefix("OPEN AFTER "))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| format!("the open port gave no answer:\n{text}"))?;
    assert!(
        after < 2.0,
        "the open port waited {after} s for the slow one:\n{text}"
    );
    assert!(text.contains("b'HOSTOPEN'"), "{text}");
    drop(slow);
    Ok(())
}

/// A listener on the loopback with a queue of length 1 that nobody takes
/// from, and the clients that fill the queue. The kernel then drops each new
/// SYN to the port, so a blocking `connect(2)` waits. Keep the value alive
/// for the whole test.
struct FullQueue {
    port: u16,
    _listener: TcpListener,
    _clients: Vec<std::net::TcpStream>,
}

fn full_queue_listener() -> std::io::Result<FullQueue> {
    use std::os::fd::AsRawFd as _;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    // SAFETY: listen(2) on an open socket with an integer backlog.
    if unsafe { libc::listen(listener.as_raw_fd(), 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let clients = (0..3)
        .filter_map(|_| {
            std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(300)).ok()
        })
        .collect();
    Ok(FullQueue {
        port,
        _listener: listener,
        _clients: clients,
    })
}
