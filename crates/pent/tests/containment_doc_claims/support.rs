//! The shared helpers of the tests of the claims: the marker of a probe,
//! a wait for a file, an agent socket, and the kind of a path.

use std::io::Write as _;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, Instant};

use crate::common::e2e::{have_tools, sandbox_ready, stderr, stdout, TestEnv};

/// The marker that each probe prints first.
pub(crate) const RAN: &str = "PENT_CHILD_RAN";

pub(crate) fn ready(test: &str) -> bool {
    have_tools(test, &["sh", "python3"]) && sandbox_ready(test)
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

/// Wait up to `secs` seconds for `path` to appear. Returns the time that
/// the wait took.
pub(crate) fn wait_for(path: &Path, secs: u64) -> Option<Duration> {
    let start = Instant::now();
    let deadline = start + Duration::from_secs(secs);
    while !path.exists() {
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Some(start.elapsed())
}

// ── Helpers ────────────────────────────────────────────────────────────────

/// Make `~/.gnupg/S.gpg-agent` in the home directory of `env` and serve
/// `PENT_AGENT_OK` on it. The path is on the mask list of pent.
pub(crate) fn agent_socket(env: &TestEnv) -> std::io::Result<PathBuf> {
    let dir = env.home.join(".gnupg");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("S.gpg-agent");
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path)?;
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            // A fake peer: the other side can be gone, and the test checks
            // what arrives, not this result.
            let _ = stream.write_all(b"PENT_AGENT_OK");
        }
    });
    Ok(path)
}

/// Run a child that prints `KIND True` when `path` is still a socket in
/// the view of the sandbox.
pub(crate) fn kind_of(env: &TestEnv, path: &Path, extra: &[&str]) -> std::io::Result<Output> {
    let script = format!(
        "import os, stat\n\
         print('{RAN}')\n\
         print('KIND', stat.S_IFMT(os.stat({p:?}).st_mode) == stat.S_IFSOCK)\n",
        p = path.display().to_string()
    );
    let mut args = vec!["run", "-w", "--key", "python3"];
    args.extend_from_slice(extra);
    args.extend_from_slice(&["--", "python3", "-I", "-c", &script]);
    env.pent(&args)
}
