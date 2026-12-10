//! The shared helpers of the tests of the supervisor: the markers of a
//! probe, a stream server of the test, the rules and the run of a probe.

use std::io::Write as _;
use std::os::fd::AsRawFd as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::sync::Arc;

use crate::common::e2e::{have_tools, sandbox_ready, stderr, stdout, TestEnv, TestResult};

/// The marker that each probe prints first.
pub(crate) const RAN: &str = "PENT_CHILD_RAN";

/// The banner of the socket that a rule allows.
pub(crate) const ALLOWED_BANNER: &str = "PENT_ALLOWED_BANNER";

/// The banner of a socket that no rule allows.
pub(crate) const VICTIM_SECRET: &str = "PENT_VICTIM_SECRET";

pub(crate) fn ready(test: &str) -> bool {
    have_tools(test, &["python3"]) && sandbox_ready(test)
}

pub(crate) fn text(out: &Output) -> String {
    format!("{}{}", stdout(out), stderr(out))
}

#[track_caller]
pub(crate) fn assert_ran(out: &Output) -> String {
    let all = text(out);
    assert!(
        all.contains(RAN),
        "the child did not run, so the test proves nothing:\n{all}"
    );
    all
}

#[track_caller]
pub(crate) fn assert_allowed(all: &str, what: &str) {
    assert!(
        all.contains(ALLOWED_BANNER),
        "the permitted connection did not work ({what}), so the test proves nothing:\n{all}"
    );
}

/// A stream server of the test. It answers each client with `banner` and
/// records the credentials of the last peer.
pub(crate) struct Server {
    /// The path of the socket.
    pub(crate) path: PathBuf,
    /// The process identifier of the last peer, in the namespace of the
    /// test.
    pub(crate) peer: Arc<AtomicI32>,
    /// The number of clients that reached the socket.
    pub(crate) reached: Arc<AtomicUsize>,
}

impl Server {
    pub(crate) fn bind(path: PathBuf, banner: &'static str) -> std::io::Result<Self> {
        // A cleanup: a path that is not there needs nothing.
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path)?;
        let peer = Arc::new(AtomicI32::new(-1));
        let reached = Arc::new(AtomicUsize::new(0));
        let (p, r) = (Arc::clone(&peer), Arc::clone(&reached));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                p.store(peer_pid(&stream), Ordering::SeqCst);
                r.fetch_add(1, Ordering::SeqCst);
                // A fake peer: the other side can be gone, and the test checks
                // what arrives, not this result.
                let _ = stream.write_all(banner.as_bytes());
            }
        });
        Ok(Self {
            path,
            peer,
            reached,
        })
    }

    pub(crate) fn text(&self) -> String {
        self.path.display().to_string()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // A cleanup: a path that is not there needs nothing.
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The process identifier of the peer of `stream`, or `-1`.
pub(crate) fn peer_pid(stream: &UnixStream) -> i32 {
    // SAFETY: a zeroed `ucred` is a valid, empty structure, and the
    // descriptor is an open Unix socket.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = u32::try_from(std::mem::size_of::<libc::ucred>()).unwrap_or(0);
    // SAFETY: `cred` and `len` are writable and match the option.
    let ret = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::from_mut(&mut cred).cast(),
            &raw mut len,
        )
    };
    if ret == 0 {
        cred.pid
    } else {
        -1
    }
}

/// Write one `unix-socket` allow rule for each path of `sockets` in the
/// rule file of the key `python3`.
pub(crate) fn install_socket_rules(env: &TestEnv, sockets: &[&Path]) -> TestResult {
    let targets: Vec<String> = sockets
        .iter()
        .map(|p| format!("unix-socket {}", p.display()))
        .collect();
    let targets: Vec<&str> = targets.iter().map(String::as_str).collect();
    env.install_rules("python3", &targets)
}

/// Run a python script under `pent run` with the key `python3`.
///
/// These tests prove the static control of the supervisor: a socket with
/// no rule gets `EACCES` at once. Such a socket asks a
/// question, except with `--network blocked`, the mode that a run with no
/// domain rule had already. `pentd/` tests the questions.
pub(crate) fn run(env: &TestEnv, script: &str) -> std::io::Result<Output> {
    env.pent(&[
        "run",
        "-w",
        "--network",
        "blocked",
        "--key",
        "python3",
        "--",
        "python3",
        "-I",
        "-c",
        script,
    ])
}
