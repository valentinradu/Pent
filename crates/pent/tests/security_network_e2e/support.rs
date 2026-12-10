//! The shared helpers of the network tests: the guard, the run of a
//! probe, the victim sockets, and the rules and the probe of a socket test.

use std::io::Write as _;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::common::e2e::{have_tools, sandbox_ready, stderr, stdout, TestEnv, TestResult};

/// Return true when this machine can run the tests of this file.
pub(crate) fn ready(test: &str) -> bool {
    have_tools(test, &["python3"]) && sandbox_ready(test)
}

/// A rule that allows only one harmless domain, so `pent run` chooses
/// proxy mode (the network namespace isolates the child).
pub(crate) const DOMAIN_RULE: &str = "domain allowed.pent-test.invalid";

/// The key of each run of this file.
pub(crate) const KEY: &str = "probe";

/// Run `pent run` with the key `probe` and the python script `script`.
pub(crate) fn run_sandboxed(env: &TestEnv, script: &str) -> std::io::Result<std::process::Output> {
    env.pent(&[
        "run", "-w", "--key", KEY, "--", "python3", "-I", "-c", script,
    ])
}

/// The output of pent and of the child, as one text.
pub(crate) fn out_text(out: &std::process::Output) -> String {
    format!("{}{}", stdout(out), stderr(out))
}

// ── The victim servers of the tests ─────────────────────────────────────────

/// A listening Unix socket of the test, with the number of clients that
/// reached it.
pub(crate) struct Victim {
    /// The path of the socket.
    path: PathBuf,
    /// The number of clients that the socket accepted.
    reached: Arc<AtomicUsize>,
}

impl Victim {
    /// Bind a Unix socket at `path` that sends `banner` to each client.
    pub(crate) fn bind(path: PathBuf, banner: &'static [u8]) -> std::io::Result<Self> {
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
    pub(crate) fn reached(&self) -> usize {
        self.reached.load(Ordering::SeqCst)
    }

    /// The path, as a string for the python script.
    pub(crate) fn text(&self) -> String {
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
pub(crate) fn private_dir() -> Option<PathBuf> {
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
pub(crate) fn install_socket_rules(env: &TestEnv, allowed_dir: &Path) -> TestResult {
    let write = format!("write {}/**", allowed_dir.display());
    let socket = format!("unix-socket {}", allowed_dir.join("allowed.sock").display());
    env.install_rules(KEY, &[&write, &socket, DOMAIN_RULE])
}

/// The python script that connects to each `(label, path)` pair and prints
/// one line for each one: `<LABEL> REACHED <bytes>` or `<LABEL> BLOCKED`.
pub(crate) fn unix_probe_script(targets: &[(&str, String)]) -> String {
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

/// The banner of the victim socket. It must never reach the child.
pub(crate) const VICTIM_SECRET: &str = "PENT_VICTIM_SECRET";

/// The banner of the socket that a rule allows.
pub(crate) const ALLOWED_BANNER: &str = "PENT_ALLOWED_BANNER";
