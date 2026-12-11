//! The shared helpers of the tests of the Linux sandbox: the harness of a
//! test, the guards that skip a test, and the marker of the child.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use crate::common;

/// The compiled `pent` binary.
pub(crate) const PENT: &str = env!("CARGO_BIN_EXE_pent");

pub(crate) type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A unique base directory for one test, with an isolated HOME and XDG.
pub(crate) struct Harness {
    pub(crate) base: PathBuf,
    pub(crate) config: PathBuf,
    pub(crate) state: PathBuf,
    home: PathBuf,
    /// The workspace (the cwd of the child); always read-write.
    pub(crate) workspace: PathBuf,
    /// A host directory that no rule names, for victim resources.
    pub(crate) outside: PathBuf,
    /// The value of `XDG_RUNTIME_DIR` (see `common::runtime_dir`).
    runtime: tempfile::TempDir,
    /// The key of each run (`pent run --key`). It has no rule file, so a
    /// run gets only the base and the workspace.
    pub(crate) key: &'static str,
}

static SEQ: AtomicU32 = AtomicU32::new(0);

impl Harness {
    /// Make the directories. Each run uses the key `key`, which has no
    /// rule file.
    pub(crate) fn new(key: &'static str) -> std::io::Result<Self> {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = root.join(format!("sec-{}-{n}", std::process::id()));
        // A cleanup: a path that is not there needs nothing.
        let _ = std::fs::remove_dir_all(&base);
        let h = Self {
            config: base.join("config"),
            state: base.join("state"),
            home: base.join("home"),
            workspace: base.join("workspace"),
            outside: base.join("outside"),
            base,
            runtime: common::runtime_dir()?,
            key,
        };
        for d in [&h.config, &h.state, &h.home, &h.workspace, &h.outside] {
            std::fs::create_dir_all(d)?;
        }
        // These tests prove static refusals. A socket or a port with no
        // rule would ask a question; without pentd it gets the refusal at
        // once (RN-8).
        common::block_pentd(h.runtime.path())?;
        Ok(h)
    }

    /// A `Command` with the isolated environment set. `argv[0]` is the
    /// program; the rest are arguments.
    pub(crate) fn command(&self, argv: &[&str]) -> Command {
        let mut cmd = Command::new(argv[0]);
        common::use_runtime(&mut cmd, &self.runtime);
        cmd.args(&argv[1..])
            .env("XDG_CONFIG_HOME", &self.config)
            .env("XDG_STATE_HOME", &self.state)
            .env("PENT_QUESTION_LIMIT_MS", "300")
            .env("HOME", &self.home)
            .env_remove("PENT_LOG")
            .current_dir(&self.workspace)
            .stdin(Stdio::null());
        cmd
    }

    /// Write `body` to `<workspace>/<name>` and return its path.
    pub(crate) fn script(&self, name: &str, body: &str) -> std::io::Result<PathBuf> {
        let path = self.workspace.join(name);
        std::fs::write(&path, body)?;
        Ok(path)
    }

    /// Run `pent run --key <key> -- <argv>` and return the output.
    pub(crate) fn run(&self, argv: &[&str]) -> std::io::Result<Output> {
        let mut full = vec![PENT, "run", "-w", "--key", self.key, "--"];
        full.extend_from_slice(argv);
        self.command(&full).output()
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        // A cleanup: a path that is not there needs nothing.
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

/// The marker that each probe prints first. It is the positive control:
/// a test that asserts the absence of a secret also needs the proof that
/// the child ran. Without it a child that never started passes the test.
pub(crate) const RAN: &str = "PENT_CHILD_RAN";

/// Fail when the child did not run.
#[track_caller]
pub(crate) fn assert_child_ran(text: &str) {
    assert!(
        text.contains(RAN),
        "the child did not run, so the test proves nothing:\n{text}"
    );
}

/// The combined stdout and stderr of an output, for messages and markers.
pub(crate) fn combined(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// True when this host can run the sandbox.
///
/// The answer comes from `pent check`, one time, before any test runs. An
/// earlier version read the output of the test itself and skipped when it
/// held the words "Landlock" or "user namespace". A real defect of pent
/// prints those words too, so a broken sandbox passed every test in this
/// file. A guard must never read the result that it guards.
fn sandbox_ready() -> bool {
    use std::sync::OnceLock;
    static READY: OnceLock<bool> = OnceLock::new();
    *READY.get_or_init(|| {
        Command::new(PENT)
            .arg("check")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    })
}

/// Skip the test when the sandbox cannot run here. The skip prints its
/// reason, and it fails the test when `PENT_REQUIRE_ALL_TESTS` is set.
#[track_caller]
pub(crate) fn skip_without_sandbox() -> bool {
    if sandbox_ready() {
        return false;
    }
    assert!(
        std::env::var_os("PENT_REQUIRE_ALL_TESTS").is_none(),
        "the sandbox does not run on this host, and PENT_REQUIRE_ALL_TESTS is set"
    );
    eprintln!("SKIP: the sandbox does not run on this host");
    true
}

/// Return true and print the reason when this host gives the command no
/// private `/proc`.
///
/// A container runtime hides a part of `/proc`, and the kernel then refuses
/// a new `proc` mount. Pent runs the command there without the PID
/// namespace and says so, thus the protection of LS-3 is genuinely absent
/// and a test of it cannot hold. `PENT_REQUIRE_ALL_TESTS` does not make
/// this skip a failure: the same test must run and pass outside a
/// container.
pub(crate) fn skip_without_private_proc() -> bool {
    let isolation = pent_sandbox::proc_isolation();
    if isolation.is_private() {
        return false;
    }
    eprintln!(
        "SKIP (container): this host gives the command no private /proc: {}",
        isolation.warning_lines().join("; ")
    );
    true
}

/// The path of `python3`. When it is not in `PATH`, `test` skips with a
/// message (see `common::e2e::skip`), and the function gives `None`.
///
/// # Panics
/// Fails the test when `python3` is absent and `PENT_REQUIRE_ALL_TESTS` is
/// set.
pub(crate) fn python3(test: &str) -> Option<PathBuf> {
    let found = std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|d| d.join("python3"))
            .find(|p| p.is_file())
    });
    if found.is_none() {
        common::e2e::skip(test, "python3 is not in PATH");
    }
    found
}

/// Wait up to 5 seconds for `path` to appear.
pub(crate) fn wait_for(path: &Path) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !path.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}
