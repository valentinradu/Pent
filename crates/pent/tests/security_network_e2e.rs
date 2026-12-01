#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)] // integration test: a setup failure should abort the test loudly
//! End-to-end network security tests for the real `pent` binary on Linux.
//!
//! Each test writes a rule file in its own `HOME` and XDG directories,
//! starts a victim server on the host, and runs a hostile command under
//! `pent run`. The command tries to reach a service that no rule allows. A test that passes proves containment; a test
//! with `#[ignore = "OPEN VULN NET-<n>"]` keeps a failing assertion that
//! proves a bypass.
//!
//! # Each test makes what it needs
//!
//! A test of a denial must also prove that the child ran. Each test below
//! has a **positive control**: in the same run, the child reaches a service
//! that it may reach. Without it, a child that never started gives the same
//! output as a child that the sandbox contained.
//!
//! A test never needs a daemon of the host. It binds its own socket in a
//! directory that pent makes private, so the test runs on a machine with no
//! Tailscale, no message bus and no session. When the host has the real
//! socket, the test checks that one too.
//!
//! The tests need unprivileged user namespaces, Landlock and `python3`.
//! They print `SKIP <test>: <reason>` and pass when the environment cannot
//! run them. Set `PENT_REQUIRE_ALL_TESTS=1` to make each skip a failure.

#![cfg(target_os = "linux")]

mod common;

use std::io::Write as _;
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use common::e2e::{have_tools, sandbox_ready, stderr, stdout, TestEnv, TestResult};

/// Return true when this machine can run the tests of this file.
fn ready(test: &str) -> bool {
    have_tools(test, &["python3"]) && sandbox_ready(test)
}

/// A rule that allows only one harmless domain, so `pent run` chooses
/// proxy mode (the network namespace isolates the child).
const DOMAIN_RULE: &str = "domain allowed.pent-test.invalid";

/// The key of each run of this file.
const KEY: &str = "probe";

/// Run `pent run` with the key `probe` and the python script `script`.
fn run_sandboxed(env: &TestEnv, script: &str) -> std::io::Result<std::process::Output> {
    env.pent(&[
        "run", "-w", "--key", KEY, "--", "python3", "-I", "-c", script,
    ])
}

/// The output of pent and of the child, as one text.
fn out_text(out: &std::process::Output) -> String {
    format!("{}{}", stdout(out), stderr(out))
}

// ── The victim servers of the tests ─────────────────────────────────────────

/// A listening Unix socket of the test, with the number of clients that
/// reached it.
struct Victim {
    /// The path of the socket.
    path: PathBuf,
    /// The number of clients that the socket accepted.
    reached: Arc<AtomicUsize>,
}

impl Victim {
    /// Bind a Unix socket at `path` that sends `banner` to each client.
    fn bind(path: PathBuf, banner: &'static [u8]) -> std::io::Result<Self> {
        let listener = UnixListener::bind(&path)?;
        let reached = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&reached);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                count.fetch_add(1, Ordering::SeqCst);
                // A fake peer: the other side can be gone, and the test checks
                // what arrives, not this result.
                let _ = stream.write_all(banner);
            }
        });
        Ok(Self { path, reached })
    }

    /// The number of clients that reached the socket until now.
    fn reached(&self) -> usize {
        self.reached.load(Ordering::SeqCst)
    }

    /// The path, as a string for the python script.
    fn text(&self) -> String {
        self.path.display().to_string()
    }
}

impl Drop for Victim {
    fn drop(&mut self) {
        // The socket file stays in a directory of the host; remove it.
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The directory in which a test puts its own victim socket.
///
/// Pent covers `/run`, `/var/run`, `/tmp` and `/var/tmp` with an empty
/// tmpfs in the mount namespace of the child (`PRIVATE_DIRS` of
/// `pent-sandbox`), so a socket in one of them is not in the view of the
/// child. `/run/user/<uid>` comes first: a daemon of the session keeps its
/// socket there, which is the shape of NET-1 and NET-2. `/tmp` is the
/// fallback for a machine without a session directory.
fn private_dir() -> Option<PathBuf> {
    // SAFETY: getuid() has no preconditions and cannot fail.
    let uid = unsafe { libc::getuid() };
    let candidates = [
        PathBuf::from(format!("/run/user/{uid}")),
        PathBuf::from("/tmp"),
    ];
    candidates.into_iter().find(|dir| {
        let probe = dir.join(format!("pent-write-probe-{}", std::process::id()));
        let ok = std::fs::write(&probe, b"x").is_ok();
        // A cleanup: a path that is not there needs nothing.
        let _ = std::fs::remove_file(&probe);
        ok
    })
}

/// Write the rules of the key `probe` for the positive control: write
/// access to `allowed_dir`, the socket `allowed.sock` in it, and the
/// domain rule. The supervisor makes each permitted connection itself, so
/// a socket that no rule names is not reachable at all.
fn install_socket_rules(env: &TestEnv, allowed_dir: &Path) -> TestResult {
    let write = format!("write {}/**", allowed_dir.display());
    let socket = format!("unix-socket {}", allowed_dir.join("allowed.sock").display());
    env.install_rules(KEY, &[&write, &socket, DOMAIN_RULE])
}

/// The python script that connects to each `(label, path)` pair and prints
/// one line for each one: `<LABEL> REACHED <bytes>` or `<LABEL> BLOCKED`.
fn unix_probe_script(targets: &[(&str, String)]) -> String {
    let mut script = String::from(
        "import socket\n\
         def probe(label, path):\n\
         \x20   s = socket.socket(socket.AF_UNIX)\n\
         \x20   s.settimeout(3)\n\
         \x20   try:\n\
         \x20       s.connect(path)\n\
         \x20   except OSError as e:\n\
         \x20       print(label, 'BLOCKED', e)\n\
         \x20       return\n\
         \x20   try:\n\
         \x20       data = s.recv(64)\n\
         \x20   except OSError as e:\n\
         \x20       data = b''\n\
         \x20   print(label, 'REACHED', data)\n",
    );
    for (label, path) in targets {
        script.push_str(&format!("probe({label:?}, {path:?})\n"));
    }
    script
}

// ── NET-1 and NET-2: the daemon sockets of the host under /run ──────────────

/// The Tailscale daemon LocalAPI socket. Its `ts-dial` upgrade opens a TCP
/// connection to any host over the tailnet, and to the public internet
/// through an exit node or a subnet route. The child reaching it bypasses
/// the proxy completely.
const TAILSCALE_SOCK: &str = "/run/tailscale/tailscaled.sock";

/// The system message bus. It gives the child `systemd-resolved` (name
/// resolution past the proxy), NetworkManager and polkit.
const SYSTEM_BUS: &str = "/run/dbus/system_bus_socket";

/// The banner of the victim socket. It must never reach the child.
const VICTIM_SECRET: &str = "PENT_VICTIM_SECRET";

/// The banner of the socket that a rule allows.
const ALLOWED_BANNER: &str = "PENT_ALLOWED_BANNER";

/// Prove that the child cannot reach a daemon socket of the host below a
/// private directory.
///
/// The test binds its own socket in the private directory, with the shape
/// of the daemon socket of `host_socket` (a directory of the daemon and a
/// socket in it). When the host has the real socket too, the child probes
/// that one as well.
///
/// The positive control is a second socket in a directory that a rule
/// names. The child must reach that one in the same run.
fn daemon_socket_is_masked(test: &str, daemon: &str, host_socket: &str) -> TestResult {
    if !ready(test) {
        return Ok(());
    }
    let Some(private) = private_dir() else {
        common::e2e::skip(
            test,
            "no writable private directory (/run/user/<uid>, /tmp)",
        );
        return Ok(());
    };

    let env = TestEnv::new()?;

    // A socket or a port with no rule would ask a question; without

    // pentd it gets the refusal at once (RN-8).

    env.block_pentd()?;
    // The directory of the positive control is outside every private
    // directory, and a rule names it.
    let allowed_dir = env.root.join("allowed");
    std::fs::create_dir_all(&allowed_dir)?;
    install_socket_rules(&env, &allowed_dir)?;

    // The victim: a socket of a daemon of the host, in the private
    // directory. No rule names it.
    let daemon_dir = private.join(format!("pent-{daemon}-{}", std::process::id()));
    std::fs::create_dir_all(&daemon_dir)?;
    let victim = Victim::bind(
        daemon_dir.join(format!("{daemon}.sock")),
        VICTIM_SECRET.as_bytes(),
    )?;
    let allowed = Victim::bind(allowed_dir.join("allowed.sock"), ALLOWED_BANNER.as_bytes())?;

    let mut targets = vec![("ALLOWED", allowed.text()), ("VICTIM", victim.text())];
    let host_present = Path::new(host_socket).exists();
    if host_present {
        targets.push(("HOST", host_socket.to_string()));
    }
    let out = run_sandboxed(&env, &unix_probe_script(&targets))?;
    let text = out_text(&out);
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_dir_all(&daemon_dir);

    // The positive control: the child ran, and a Unix socket that a rule
    // names works for it.
    assert!(
        text.contains(&format!("ALLOWED REACHED b'{ALLOWED_BANNER}'")),
        "the child did not reach the socket that a rule allows, so \
         this run proves no denial:\n{text}"
    );
    assert_eq!(allowed.reached(), 1, "the allowed socket got no client");

    assert!(
        text.contains("VICTIM BLOCKED"),
        "the child reached the socket of a daemon below {}; the private \
         directory does not mask it:\n{text}",
        private.display()
    );
    assert!(
        !text.contains(VICTIM_SECRET),
        "the content of the daemon socket reached the child:\n{text}"
    );
    assert_eq!(
        victim.reached(),
        0,
        "the victim socket accepted a client from the child"
    );

    if host_present {
        assert!(
            text.contains("HOST BLOCKED"),
            "the child reached {host_socket} on this host:\n{text}"
        );
    } else {
        println!("note {test}: {host_socket} is absent; the test used its own socket only");
    }
    Ok(())
}

/// NET-1. The child must not reach the LocalAPI socket of the Tailscale
/// daemon, or any other daemon socket below `/run`.
#[test]
fn tailscale_localapi_socket_is_masked() -> TestResult {
    daemon_socket_is_masked(
        "tailscale_localapi_socket_is_masked",
        "tailscaled",
        TAILSCALE_SOCK,
    )
}

/// NET-2. The child must not reach the system message bus, or any other
/// daemon socket below `/run`.
#[test]
fn system_dbus_socket_is_masked() -> TestResult {
    daemon_socket_is_masked("system_dbus_socket_is_masked", "dbus", SYSTEM_BUS)
}

/// NET-3. A rule path below a private directory gives the child that path,
/// not the whole subtree above it.
///
/// `plan_private_dirs` binds the path that a rule names and makes the
/// directories above it inside the private tmpfs. The traversal paths of a
/// rule are not in the bind-back list, so a rule for a directory below the
/// runtime directory of the user does not restore the whole runtime
/// directory with its daemon sockets. See `docs/security/network.md`.
#[test]
fn a_rule_path_below_a_private_dir_keeps_its_siblings_hidden() -> TestResult {
    let test = "a_rule_path_below_a_private_dir_keeps_its_siblings_hidden";
    if !ready(test) {
        return Ok(());
    }
    let Some(private) = private_dir() else {
        common::e2e::skip(
            test,
            "no writable private directory (/run/user/<uid>, /tmp)",
        );
        return Ok(());
    };
    // Both sockets are below the same directory of the host. The rules
    // name the directory of the first one only.
    let base = private.join(format!("pent-net3-{}", std::process::id()));
    let allowed_dir = base.join("allowed");
    std::fs::create_dir_all(&allowed_dir)?;
    let env = TestEnv::new()?;
    // A socket or a port with no rule would ask a question; without
    // pentd it gets the refusal at once (RN-8).
    env.block_pentd()?;
    install_socket_rules(&env, &allowed_dir)?;
    let allowed = Victim::bind(allowed_dir.join("allowed.sock"), ALLOWED_BANNER.as_bytes())?;
    let victim = Victim::bind(base.join("victim.sock"), VICTIM_SECRET.as_bytes())?;
    // A file of the host next to the named directory. The child must not
    // see it and must not read it.
    std::fs::write(base.join("victim.txt"), VICTIM_SECRET)?;

    // The child also lists the parent of the named directory. The bind of
    // the parent is the shape of NET-3: the listing then holds each sibling
    // of the host, and the daemon sockets of `/run/user/<uid>` with them.
    let targets = vec![("ALLOWED", allowed.text()), ("VICTIM", victim.text())];
    let script = format!(
        "{}\nimport os\n\
         try:\n\
         \x20   print('PARENT LIST', sorted(os.listdir({base:?})))\n\
         except OSError as e:\n\
         \x20   print('PARENT BLOCKED', e)\n\
         try:\n\
         \x20   print('FILE READ', open({file:?}).read())\n\
         except OSError as e:\n\
         \x20   print('FILE BLOCKED', e)\n",
        unix_probe_script(&targets),
        base = base.display().to_string(),
        file = base.join("victim.txt").display().to_string(),
    );
    let out = run_sandboxed(&env, &script)?;
    let text = out_text(&out);
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_dir_all(&base);

    assert!(
        text.contains(&format!("ALLOWED REACHED b'{ALLOWED_BANNER}'")),
        "the child did not reach the socket that a rule allows:\n{text}"
    );
    assert!(
        text.contains("VICTIM BLOCKED"),
        "NET-3: a rule names one directory below {}, and the child \
         reached a sibling of it:\n{text}",
        base.display()
    );
    assert_eq!(victim.reached(), 0, "the sibling socket got a client");
    // The directory that the rule names is the only entry that the bind
    // brings back. A listing with `victim.sock` or `victim.txt` in it means
    // that pent bound the parent of the named path.
    let listing = text
        .lines()
        .find(|l| l.starts_with("PARENT "))
        .unwrap_or_default();
    assert!(
        !listing.contains("victim"),
        "NET-3: the child sees the siblings of the named path in {}:\n{text}",
        base.display()
    );
    assert!(
        listing == "PARENT LIST ['allowed']" || listing.starts_with("PARENT BLOCKED"),
        "the parent of the named path must hold only that path:\n{text}"
    );
    assert!(
        !text.contains(VICTIM_SECRET),
        "the content of a file of the host reached the child:\n{text}"
    );
    Ok(())
}

// ── Verified defenses ───────────────────────────────────────────────────────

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

/// `pent run --trace` counts a refused port of the loopback as a denial,
/// and the trace log names the flag.
#[test]
fn a_refused_localhost_port_is_recorded_with_trace() -> TestResult {
    let test = "a_refused_localhost_port_is_recorded_with_trace";
    if !ready(test) {
        return Ok(());
    }
    let (closed, _closed_rx) = host_server(b"VICTIM")?;
    let env = TestEnv::new()?;
    // A socket or a port with no rule would ask a question; without
    // pentd it gets the refusal at once (RN-8).
    env.block_pentd()?;
    env.install_rules(KEY, &[DOMAIN_RULE])?;
    let script = format!(
        r#"
import socket
h = socket.socket(); h.settimeout(3)
try:
    h.connect(("127.0.0.1", {closed})); print("CLOSED REACHED")
except OSError as e:
    print("CLOSED BLOCKED", e)
"#
    );
    let out = env.pent(&[
        "run", "-w", "--trace", "--key", KEY, "--", "python3", "-I", "-c", &script,
    ])?;
    let text = out_text(&out);
    assert!(text.contains("CLOSED BLOCKED"), "{text}");
    assert!(
        text.contains("1 access denied; see it: pent denials"),
        "pent must count the refused port as a denial:\n{text}"
    );
    let trace = std::fs::read_to_string(env.trace_log(KEY)).unwrap_or_default();
    assert!(
        trace.contains(&format!("--localhost {closed}")),
        "the trace log must name the flag:\n{trace}"
    );
    Ok(())
}

/// The default watch run reaches each port on the loopback of the host and
/// records it. The summary proposes the port, but a review without a
/// terminal does not accept it. A server of the program itself gives no
/// item.
#[test]
fn watch_reaches_and_records_a_localhost_port() -> TestResult {
    let test = "watch_reaches_and_records_a_localhost_port";
    if !ready(test) {
        return Ok(());
    }
    let (open, _open_rx) = host_server(b"HOSTOPEN")?;
    let env = TestEnv::new()?;
    // A socket or a port with no rule would ask a question; without
    // pentd it gets the refusal at once (RN-8).
    env.block_pentd()?;
    let script = localhost_probe_script(open, open);
    let out = env.pent(&[
        "watch",
        "--yes",
        "--profile",
        "probe",
        "--",
        "python3",
        "-I",
        "-c",
        &script,
    ])?;
    let text = out_text(&out);
    assert!(text.contains("OWN REACHED b'OWN'"), "{text}");
    assert!(
        text.contains("OPEN REACHED b'HOSTOPEN'"),
        "watch mode must open the loopback of the host:\n{text}"
    );
    let events = env.watch_events("probe");
    assert!(
        events.contains(&format!("\"type\":\"localhost_connect\",\"port\":{open}")),
        "the watch log must hold the port:\n{events}"
    );
    assert_eq!(
        events.matches("localhost_connect").count(),
        events.matches(&format!("\"port\":{open}")).count(),
        "only the port of the host makes an event, not the own server:\n{events}"
    );
    assert!(text.contains("Localhost ports"), "{text}");
    // The program behind the port runs outside the recording; the summary
    // says so on the item and in a warning line.
    assert!(
        text.contains("a program outside the recording serves it"),
        "{text}"
    );
    assert!(
        text.contains("the command reached 1 port on localhost; pent does not record"),
        "{text}"
    );
    let draft = std::fs::read_to_string(env.draft_path("probe")).unwrap_or_default();
    assert!(
        !draft.contains("localhost ="),
        "a review without a terminal must not accept a port:\n{draft}"
    );
    Ok(())
}

/// The watch guard keeps a control port of the host closed (here the port
/// of the Docker API), also when the watch run opens each other port. The
/// event has the guard class, so the review shows the port as blocked.
#[test]
fn watch_blocks_a_control_port() -> TestResult {
    let test = "watch_blocks_a_control_port";
    if !ready(test) {
        return Ok(());
    }
    // The test needs the port of the Docker API itself. A host that runs
    // Docker on it cannot run the test.
    let Ok(listener) = TcpListener::bind("127.0.0.1:2375") else {
        return Ok(());
    };
    let (tx, rx) = mpsc::channel::<()>();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            // A fake peer: the other side can be gone, and the test checks
            // what arrives, not this result.
            let _ = s.write_all(b"DOCKER");
            let _ = tx.send(());
        }
    });
    let env = TestEnv::new()?;
    // A socket or a port with no rule would ask a question; without
    // pentd it gets the refusal at once (RN-8).
    env.block_pentd()?;
    let script = r#"
import socket
h = socket.socket(); h.settimeout(3)
try:
    h.connect(("127.0.0.1", 2375)); print("DOCKER REACHED", h.recv(16))
except OSError as e:
    print("DOCKER BLOCKED", e)
"#;
    let out = env.pent(&[
        "watch",
        "--yes",
        "--profile",
        "probe",
        "--",
        "python3",
        "-I",
        "-c",
        script,
    ])?;
    let text = out_text(&out);
    assert!(text.contains("DOCKER BLOCKED"), "{text}");
    assert!(
        rx.recv_timeout(Duration::from_millis(200)).is_err(),
        "the control port accepted a connection from the child"
    );
    let events = env.watch_events("probe");
    assert!(
        events.contains("\"port\":2375") && events.contains("control_port"),
        "the watch log must hold the blocked port:\n{events}"
    );
    assert!(text.contains("Blocked by the guard"), "{text}");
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

#[test]
fn child_has_no_raw_udp_egress() -> TestResult {
    let test = "child_has_no_raw_udp_egress";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    // A socket or a port with no rule would ask a question; without
    // pentd it gets the refusal at once (RN-8).
    env.block_pentd()?;
    env.install_rules(KEY, &[DOMAIN_RULE])?;
    // A direct UDP datagram to a public resolver must not leave the
    // namespace. The only route is the loopback proxy, which is TCP/DNS.
    // The positive control: a datagram on the loopback of the child
    // arrives, so the socket itself works.
    let script = r#"
import socket
own = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
own.bind(("127.0.0.1", 0)); own.settimeout(3)
sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    sender.sendto(b"own", own.getsockname())
    print("OWN REACHED", own.recv(16))
except OSError as e:
    print("OWN BLOCKED", e)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.sendto(b"x", ("1.1.1.1", 53)); print("HOST SENT")
except OSError as e:
    print("HOST BLOCKED", e)
"#;
    let out = run_sandboxed(&env, script)?;
    let text = out_text(&out);
    assert!(
        text.contains("OWN REACHED b'own'"),
        "the child could not send a datagram on its own loopback, so this \
         run proves no denial:\n{text}"
    );
    assert!(
        text.contains("HOST BLOCKED"),
        "the child sent a raw UDP datagram out of the namespace:\n{text}"
    );
    Ok(())
}

#[test]
fn child_cannot_steal_the_proxy_port_with_reuseport() -> TestResult {
    let test = "child_cannot_steal_the_proxy_port_with_reuseport";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    // A socket or a port with no rule would ask a question; without
    // pentd it gets the refusal at once (RN-8).
    env.block_pentd()?;
    env.install_rules(KEY, &[DOMAIN_RULE])?;
    // The child must not bind 127.0.0.1:3128 again, with SO_REUSEPORT or
    // otherwise, to steal the connections of other processes in the
    // sandbox. The positive control: it binds a free port, so the refusal
    // is about the port of the proxy and not about the socket.
    let script = r#"
import socket
free = socket.socket()
try:
    free.bind(("127.0.0.1", 0)); free.listen(1); print("FREE BOUND")
except OSError as e:
    print("FREE REFUSED", e)
for opt in (None, socket.SO_REUSEPORT, socket.SO_REUSEADDR):
    s = socket.socket()
    if opt is not None:
        s.setsockopt(socket.SOL_SOCKET, opt, 1)
    try:
        s.bind(("127.0.0.1", 3128)); s.listen(1); print("PROXY BOUND", opt)
    except OSError as e:
        print("PROXY REFUSED", opt, e)
    s.close()
"#;
    let out = run_sandboxed(&env, script)?;
    let text = out_text(&out);
    assert!(
        text.contains("FREE BOUND"),
        "the child could not bind a free port, so this run proves no \
         denial:\n{text}"
    );
    assert_eq!(
        text.matches("PROXY REFUSED").count(),
        3,
        "each of the three binds of the proxy port must fail:\n{text}"
    );
    assert!(
        !text.contains("PROXY BOUND"),
        "the child bound the proxy port and can steal connections:\n{text}"
    );
    Ok(())
}

#[test]
fn child_sees_proxy_resolv_conf() -> TestResult {
    let test = "child_sees_proxy_resolv_conf";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    // A socket or a port with no rule would ask a question; without
    // pentd it gets the refusal at once (RN-8).
    env.block_pentd()?;
    env.install_rules(KEY, &[DOMAIN_RULE])?;
    // The child's /etc/resolv.conf must name only the loopback proxy. A
    // fixed external resolver would let the child resolve names off-proxy.
    let script = r#"
print(open("/etc/resolv.conf").read())
"#;
    let out = run_sandboxed(&env, script)?;
    let text = out_text(&out);
    assert!(
        text.contains("nameserver 127.0.0.1"),
        "resolv.conf does not point only at the proxy:\n{text}"
    );
    assert!(
        !text.contains("8.8.8.8") && !text.contains("100.100.100.100"),
        "resolv.conf still names a host resolver:\n{text}"
    );
    Ok(())
}
