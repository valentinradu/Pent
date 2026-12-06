//! Integration tests for the Unix socket rules and for the network options
//! of `pent watch`.
//!
//! Each test uses its own `HOME`, `XDG_CONFIG_HOME` and `XDG_STATE_HOME`
//! below `CARGO_TARGET_TMPDIR`, thus no test reads or changes the real files
//! of the user. The home directory is not below `/tmp`, because the summary
//! omits each path below `/tmp`. Each pent process starts in a new session
//! (`setsid`), so pent cannot open `/dev/tty` and never waits for an answer.
//!
//! `pent watch` needs the recorder of the platform. A host without
//! unprivileged user namespaces cannot run it. Each test that records a run
//! checks the message of such a host and stops.

mod common;

use std::fs;
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PENT: &str = env!("CARGO_BIN_EXE_pent");

/// An isolated home, workspace and XDG directories for one test.
struct Env {
    _root: tempfile::TempDir,
    runtime: tempfile::TempDir,
    home: PathBuf,
    workspace: PathBuf,
    config: PathBuf,
    state: PathBuf,
}

impl Env {
    fn new() -> std::io::Result<Self> {
        let root = tempfile::Builder::new()
            .prefix("sockets-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
        let home = root.path().join("home");
        let workspace = home.join("work/app");
        fs::create_dir_all(&workspace)?;
        Ok(Self {
            config: root.path().join("config"),
            state: root.path().join("state"),
            home,
            workspace,
            _root: root,
            runtime: common::runtime_dir()?,
        })
    }

    fn pent(&self, args: &[&str]) -> std::io::Result<Output> {
        self.command(args).output()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(PENT);
        common::use_runtime(&mut cmd, &self.runtime);
        cmd.args(args)
            .current_dir(&self.workspace)
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.config)
            .env("XDG_STATE_HOME", &self.state)
            .env("PENT_FILE_DEADLINE_MS", "300")
            .env("CLICOLOR", "0")
            .env("NO_COLOR", "1")
            .env_remove("CLICOLOR_FORCE")
            .env_remove("PENT_LOG")
            .stdin(Stdio::null());
        // SAFETY: setsid() is async-signal-safe and has no memory-safety
        // preconditions. The child gets a new session without a controlling
        // terminal, so pent cannot open /dev/tty and never waits for input.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        cmd
    }

    /// Write the allow rules `targets` as the rule file of `key`. See
    /// `common::rule_file_text` for the form of a target.
    fn install_rules(&self, key: &str, targets: &[&str]) -> TestResult {
        let text = common::rule_file_text(targets).map_err(|e| e.to_string())?;
        common::write_rule_file(&self.state, key, &text)?;
        Ok(())
    }
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

// ============================================================================
// A. The Unix socket rules
// ============================================================================

/// `pent run --unix-socket PATH` is accepted next to `--read` and
/// `--write`, and it does not stop the command.
#[test]
fn run_accepts_the_unix_socket_flag() -> TestResult {
    let env = Env::new()?;
    let socket = env.home.join("agent.sock");
    let socket = socket.to_string_lossy().into_owned();
    let out = env.pent(&[
        "run",
        "-w",
        "--unix-socket",
        &socket,
        "--unix-socket",
        "~/other.sock",
        "--",
        "true",
    ])?;
    let err = stderr(&out);
    assert!(!err.contains("unexpected argument"), "{err}");
    assert!(!err.contains("panicked"), "{err}");
    if !out.status.success() {
        // A host without Landlock cannot run the sandbox.
        assert!(
            err.contains("Landlock") || err.contains("namespace"),
            "{err}"
        );
    }
    Ok(())
}

/// A unix-socket rule of the key reaches the run too, and the run applies
/// it.
#[test]
fn run_accepts_a_socket_rule_of_the_key() -> TestResult {
    let env = Env::new()?;
    let socket = env.home.join(".gnupg/S.gpg-agent");
    env.install_rules("true", &[&format!("unix-socket {}", socket.display())])?;
    let out = env.pent(&["run", "-w", "--", "true"])?;
    let err = stderr(&out);
    assert!(!err.contains("invalid"), "{err}");
    assert!(!err.contains("does not apply the rule"), "{err}");
    assert!(!err.contains("panicked"), "{err}");
    if !out.status.success() {
        assert!(
            err.contains("Landlock") || err.contains("namespace"),
            "{err}"
        );
    }
    Ok(())
}

// ============================================================================
// B. The network options of pent watch
// ============================================================================

// ============================================================================
// C. The warning lines of the summary
// ============================================================================
