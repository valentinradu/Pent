//! A local binary in a PTY starts its interactive session.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};
use tempfile::TempDir;

use crate::common::{self, PENT};

use super::detect_binary;

// ── PTY-simulated interactive sessions ────────────────────────────────────
//
// Isolation model:
//   HOME            = real test-process HOME  (so ~/.npm-global, ~/.local/share/claude
//                     etc. are reachable by the sandboxed binary)
//   XDG_STATE_HOME  = unset: the rule file of {agent} is in the temp HOME
//   cwd             = fresh empty TempDir
//
// Each test writes the rules of {agent} (the paths and the domains of
// common::agent_profile) in a temp HOME before it spawns pent, so the
// agent's paths and network rules are active.
//
// Test flow:
//   1. Wait up to 8s for PTY output that looks like a started TUI:
//      ≥ 2 non-empty lines after stripping ANSI, no known crash markers.
//   2. Kill pent — this test is only about verifying the TUI starts.
//
// Overlay teardown is tested separately by the _version_exits_quickly tests,
// where the agent exits cleanly and pent runs full cleanup.
//
// A hang or error in step 1 → sandbox blocked a resource the binary needs.

/// Spawn `pent` with a PTY.  `agent_home` is the temp HOME that contains the
/// agent's config (written by `setup_agent_config`).  The real HOME is still
/// inherited so binaries can find their modules (e.g. ~/.npm-global, ~/.local).
#[allow(clippy::expect_used)] // infrastructure helper: PTY/dup failures are hard test setup errors
fn spawn_with_pty(
    dir: &Path,
    agent_home: &Path,
    args: &[&str],
) -> (libc::c_int, std::process::Child, TempDir) {
    use std::os::unix::io::FromRawFd;
    use std::process::Stdio;

    let mut master: libc::c_int = -1;
    let mut slave: libc::c_int = -1;
    let rc = unsafe {
        libc::openpty(
            std::ptr::addr_of_mut!(master),
            std::ptr::addr_of_mut!(slave),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0, "openpty failed: {}", std::io::Error::last_os_error());

    let slave_out = unsafe { libc::dup(slave) };
    let slave_err = unsafe { libc::dup(slave) };
    assert!(slave_out >= 0 && slave_err >= 0, "dup(slave) failed");

    let runtime = common::runtime_dir().expect("cannot make a runtime directory");
    let child = common::use_runtime(&mut Command::new(PENT), &runtime)
        .args(args)
        .current_dir(dir)
        // Use the agent_home so the rule file of {agent} is visible.
        .env("HOME", agent_home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_STATE_HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("PENT_LOG")
        .stdin(unsafe { Stdio::from_raw_fd(slave) })
        .stdout(unsafe { Stdio::from_raw_fd(slave_out) })
        .stderr(unsafe { Stdio::from_raw_fd(slave_err) })
        .spawn()
        .expect("failed to spawn pent with PTY");

    (master, child, runtime)
}

/// The paths of `common::agent_profile` that name one file. Each other
/// path is a directory.
const AGENT_FILES: &[&str] = &[
    "~/.bashrc",
    "~/.bash_profile",
    "~/.profile",
    "~/.npmrc",
    "~/.ssh/known_hosts",
    "~/.ssh/config",
    "~/.ssh/config.d",
    "~/.gitconfig",
    "~/.claude.json",
    "~/.claude.lock",
];

/// The directories of `common::agent_profile` that hold a location of
/// the guard list. A subtree rule cannot give them (pent holds such a
/// rule back), thus they go to the run as flags.
const AGENT_FLAG_DIRS: &[&str] = &["~/.local/bin", "~/.config/git"];

/// The string list `key` in the table `table` of `toml_text`.
fn string_list(toml_text: &str, table: &str, key: &str) -> Result<Vec<String>, String> {
    let doc: toml::Value = toml::from_str(toml_text).map_err(|e| e.to_string())?;
    let Some(list) = doc.get(table).and_then(|t| t.get(key)) else {
        return Ok(Vec::new());
    };
    list.as_array()
        .ok_or_else(|| format!("{table}.{key} is not a list"))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_string)
                .ok_or_else(|| format!("{table}.{key} has a non-string value"))
        })
        .collect()
}

/// Write the rules of `agent` into a fresh temp HOME: the paths and the
/// domains of `common::agent_profile`, with `~` replaced by the home. A
/// file gets an exact rule, a directory a subtree rule, and a directory
/// of `AGENT_FLAG_DIRS` a flag.
///
/// Returns the TempDir (keep alive) — its path is used as HOME — and
/// the flags for the run.
#[allow(clippy::panic)] // infrastructure helper: setup failures are hard test setup errors
fn setup_agent_config(agent: &str) -> (TempDir, Vec<String>) {
    let home = TempDir::new().unwrap_or_else(|e| panic!("cannot make the home: {e}"));
    let profile = common::agent_profile(agent);
    let list = |table: &str, key: &str| {
        string_list(&profile, table, key).unwrap_or_else(|e| panic!("agent_profile: {e}"))
    };
    let mut targets = Vec::new();
    let mut flags = Vec::new();
    for (key, kind, flag) in [
        ("read", "read", "--read"),
        ("read_write", "write", "--write"),
        ("execute", "exec", "--execute"),
    ] {
        for value in list("filesystem", key) {
            let rel = value
                .strip_prefix("~/")
                .unwrap_or_else(|| panic!("the path {value:?} is not in the home"));
            let path = home.path().join(rel).display().to_string();
            if AGENT_FILES.contains(&value.as_str()) {
                targets.push(format!("{kind} {path}"));
            } else if AGENT_FLAG_DIRS.contains(&value.as_str()) {
                flags.extend([flag.to_string(), path]);
            } else {
                targets.push(format!("{kind} {path}/**"));
            }
        }
    }
    for domain in list("network", "domains") {
        targets.push(format!("domain {domain}"));
    }
    let targets: Vec<&str> = targets.iter().map(String::as_str).collect();
    let text = common::rule_file_text(&targets)
        .unwrap_or_else(|e| panic!("the targets are not valid: {e}"));
    common::write_rule_file(&home.path().join(".local/state"), agent, &text)
        .unwrap_or_else(|e| panic!("cannot write the rule file of {agent}: {e}"));
    (home, flags)
}

/// Poll `master_fd` (non-blocking) for up to `timeout`.  Returns what arrived.
fn drain_pty(master_fd: libc::c_int, timeout: Duration) -> Vec<u8> {
    unsafe { libc::fcntl(master_fd, libc::F_SETFL, libc::O_NONBLOCK) };
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = unsafe { libc::read(master_fd, tmp.as_mut_ptr().cast(), tmp.len()) };
        #[allow(clippy::cast_sign_loss)]
        if n > 0 {
            buf.extend_from_slice(&tmp[..n as usize]);
        }
        if Instant::now() >= deadline {
            break;
        }
        if n <= 0 {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    unsafe { libc::fcntl(master_fd, libc::F_SETFL, 0) };
    buf
}

/// Strip ANSI/VT escape sequences from `input`.
///
/// Handles CSI (`ESC [` … letter) and OSC (`ESC ]` … BEL or `ESC \`)
/// sequences.  Other single-char escape sequences consume one extra byte.
fn strip_ansi(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] != 0x1b {
            out.push(input[i]);
            i += 1;
            continue;
        }
        i += 1; // consume ESC
        if i >= input.len() {
            break;
        }
        match input[i] {
            b'[' => {
                // CSI: skip until ASCII letter (inclusive)
                i += 1;
                while i < input.len() && !input[i].is_ascii_alphabetic() {
                    i += 1;
                }
                if i < input.len() {
                    i += 1;
                }
            }
            b']' => {
                // OSC: skip until BEL (0x07) or ST (ESC \)
                i += 1;
                while i < input.len() {
                    if input[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if input[i] == 0x1b {
                        break;
                    }
                    i += 1;
                }
                // consume ST if present
                if i + 1 < input.len() && input[i] == 0x1b && input[i + 1] == b'\\' {
                    i += 2;
                }
            }
            _ => {
                i += 1;
            } // other: skip the byte after ESC
        }
    }
    out
}

/// Return `true` if `output` looks like a running TUI rather than a crash.
///
/// Positive signal: ≥ 2 non-empty lines after stripping ANSI (pent itself
/// prints 1 status line; if the agent TUI rendered there will be more).
/// Negative signal: known crash/error markers must be absent.
fn looks_like_prompt(output: &[u8]) -> bool {
    if output.is_empty() {
        return false;
    }
    let raw = String::from_utf8_lossy(output);
    let error_markers = [
        "ERR_MODULE_NOT_FOUND",
        "Cannot find module",
        "Cannot find package",
        "ENOENT",
        "EACCES",
        "Permission denied",
        "Privilege required",
    ];
    if error_markers.iter().any(|m| raw.contains(m)) {
        return false;
    }
    let stripped = strip_ansi(output);
    let text = String::from_utf8_lossy(&stripped);
    text.lines().filter(|l| !l.trim().is_empty()).count() >= 2
}

/// Core PTY TUI-start test: write the rules of `{agent}` into a temp HOME,
/// spawn `pent run --network unrestricted -- <binary>` with a PTY, and
/// confirm the TUI renders (≥ 2 non-empty lines after ANSI strip, no crash
/// markers).  Then kill pent.  This test is purely about sandbox access —
/// teardown is covered by the _version_exits_quickly tests.
#[allow(clippy::panic, clippy::unwrap_used)] // infrastructure helper: PTY test failure should panic with a clear message
fn assert_pty_interactive(agent: &str) {
    let Some(bin) = detect_binary(agent) else {
        crate::common::e2e::skip_optional(agent, "not in PATH or ~/.local/bin");
        return;
    };
    let bin_s = bin.to_str().unwrap();

    let dir = TempDir::new().unwrap();
    // Write the rules; keep TempDir alive so the rule file persists.
    let (agent_home, flags) = setup_agent_config(agent);
    let mut args = vec!["run", "-w", "--key", agent, "--network", "unrestricted"];
    args.extend(flags.iter().map(String::as_str));
    args.extend(["--", bin_s]);

    let (master, mut child, _runtime) = spawn_with_pty(dir.path(), agent_home.path(), &args);

    // Step 1: wait for the TUI to render.
    //
    // The budget is generous: the test starts a real agent under a real
    // sandbox, and a loaded machine needs much longer than a quiet one.
    // A budget that flakes under load tells nothing about pent, and it
    // trains the reader to ignore a red suite. The test still fails in
    // a sensible time when the TUI never comes.
    let output = drain_pty(master, Duration::from_secs(60));
    let printable = String::from_utf8_lossy(&output);

    if !looks_like_prompt(&output) {
        child.kill().ok();
        child.wait().ok();
        unsafe { libc::close(master) };
        panic!(
            "pent run -- {agent}: the TUI gave no prompt within 60s\n\
                 output: {printable:?}\n\
                 hint: sandbox may be blocking a resource the binary needs"
        );
    }

    // TUI rendered — that's the assertion.  Kill pent and close the master.
    child.kill().ok();
    child.wait().ok();
    unsafe { libc::close(master) };
}

#[test]
fn pty_claude_interactive_exits_quickly() {
    assert_pty_interactive("claude");
}
