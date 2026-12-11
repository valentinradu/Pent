//! The no-hang smoke tests of `pent run`: each run must exit before a
//! short deadline. This file holds the shared helpers.

use std::io::Read as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

use crate::common::{self, PENT};

mod baseline;
mod proxy;
mod pty;
mod version;

// ============================================================================
// L. Run — no-hang smoke tests (Linux only, no root required)
//
// Each test spawns `pent run -- <binary>` and asserts the process exits within
// a short deadline.  A hung process fails the test with "timeout expired".
// The tests cover two cases the user reported:
//   • System binaries (e.g. /usr/bin/true, /usr/bin/curl) — known to work.
//   • User-local binaries (e.g. ~/.local/bin/claude) — known to hang.
// ============================================================================

/// Spawn `pent` with `args` in `dir`; kill it if it has not exited after
/// `timeout_secs`.  Returns `(finished_before_deadline, stderr_text)`.
///
/// `home` must be a temp dir from [`rules_home`] — it is set as `$HOME`
/// so the real `~/.config/pent` is invisible to pent.
/// `XDG_CONFIG_HOME`, `XDG_STATE_HOME` and `XDG_DATA_HOME` are also
/// cleared so they cannot override the isolated home.
/// stdout is discarded (`Stdio::null`) — we only capture stderr for
/// diagnostics.  stderr is drained in a background thread so the child
/// can never block on a full pipe.
#[allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)] // infrastructure helper: spawn/pipe failures are hard test setup errors
fn pent_timeout(dir: &Path, home: &Path, args: &[&str], timeout_secs: u64) -> (bool, String) {
    let runtime = common::runtime_dir().unwrap();
    let mut child = common::use_runtime(&mut Command::new(PENT), &runtime)
        .args(args)
        .current_dir(dir)
        .env("HOME", home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_STATE_HOME")
        .env_remove("XDG_DATA_HOME")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn pent: {e}"));

    let mut stderr_pipe = child.stderr.take().unwrap();
    let (err_tx, err_rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        let mut buf = String::new();
        stderr_pipe.read_to_string(&mut buf).ok();
        // The receiver can be gone when the test ended.
        let _ = err_tx.send(buf);
    });

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let exited = loop {
        match child.try_wait().expect("try_wait failed") {
            Some(_) => break true,
            None if Instant::now() >= deadline => {
                // The facts of the hang, before the kill ends them.
                let facts = hang_facts(child.id(), &runtime, home);
                eprintln!("{facts}");
                child.kill().ok();
                child.wait().ok();
                break false;
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    };

    let stderr = err_rx
        .recv_timeout(Duration::from_secs(1))
        .unwrap_or_default();
    (exited, stderr)
}

/// The facts of a run that hangs: each process below `root` with its
/// state, its wait channel and its system call, then the open questions
/// of pentd. A test prints them before it stops the run.
fn hang_facts(root: u32, runtime: &TempDir, home: &Path) -> String {
    let read = |pid: u32, name: &str| {
        std::fs::read_to_string(format!("/proc/{pid}/{name}"))
            .map(|t| t.trim().to_string())
            .unwrap_or_else(|e| format!("({e})"))
    };
    // The parent of each process, from the field after the name in `stat`.
    let parent = |pid: u32| -> Option<u32> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let rest = stat.rsplit_once(')')?.1;
        rest.split_whitespace().nth(1)?.parse().ok()
    };
    let pids: Vec<u32> = std::fs::read_dir("/proc")
        .map(|dir| {
            dir.filter_map(Result::ok)
                .filter_map(|e| e.file_name().to_str()?.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    let mut tree = vec![root];
    let mut grew = true;
    while grew {
        grew = false;
        for pid in &pids {
            if !tree.contains(pid) && parent(*pid).is_some_and(|p| tree.contains(&p)) {
                tree.push(*pid);
                grew = true;
            }
        }
    }
    let mut text = String::from("the run hangs; its processes:\n");
    for pid in tree {
        let state = read(pid, "status")
            .lines()
            .find(|l| l.starts_with("State:"))
            .unwrap_or_default()
            .to_string();
        text.push_str(&format!(
            "  {pid} {} {state} wchan={} syscall={}\n    cmdline={}\n",
            read(pid, "comm"),
            read(pid, "wchan"),
            read(pid, "syscall"),
            read(pid, "cmdline").replace('\0', " "),
        ));
    }
    let questions = common::use_runtime(&mut Command::new(PENT), runtime)
        .args(["questions"])
        .env("HOME", home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    if let Ok(mut questions) = questions {
        let end = Instant::now() + Duration::from_secs(3);
        while questions.try_wait().ok().flatten().is_none() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(50));
        }
        // A `pent questions` that hangs too is a fact; the kill ends it.
        let _ = questions.kill();
        if let Ok(out) = questions.wait_with_output() {
            text.push_str(&format!(
                "pent questions:\n{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
    }
    text
}

/// Make a temp `$HOME` with the rule file of `key`. The rule file has
/// the allow rules `targets` (see [`common::rule_file_text`]). With no
/// target, the home has no rule file.
#[allow(clippy::panic)] // infrastructure helper: setup failures are hard test setup errors
fn rules_home(key: &str, targets: &[&str]) -> TempDir {
    let home = TempDir::new().unwrap_or_else(|e| panic!("cannot make the home: {e}"));
    if !targets.is_empty() {
        let text = common::rule_file_text(targets)
            .unwrap_or_else(|e| panic!("the targets are not valid: {e}"));
        common::write_rule_file(&home.path().join(".local/state"), key, &text)
            .unwrap_or_else(|e| panic!("cannot write the rule file of {key}: {e}"));
    }
    home
}

/// Find `name` via `which`; fall back to `~/.local/bin/<name>`.
fn detect_binary(name: &str) -> Option<std::path::PathBuf> {
    if let Ok(out) = Command::new("which").arg(name).output() {
        if out.status.success() {
            let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !p.is_empty() {
                return Some(std::path::PathBuf::from(p));
            }
        }
    }
    let home = std::env::var("HOME").ok()?;
    let candidate = std::path::PathBuf::from(home).join(".local/bin").join(name);
    candidate.exists().then_some(candidate)
}
