//! The run of a row: the servers of the test, pentd, the probe, and the
//! verdict of the kernel.

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::common::e2e::{
    have_tools, sandbox_ready, stderr, stdout, BoxError, TestEnv, TestResult,
};
use crate::differential::{
    resolve, Access, FsCase, Verdict, EXECUTED, GREETING, MARKER, RAN, WROTE,
};
use crate::rules::{
    file_body, install, rule_targets, rule_verdict, run_args, EXEC_PROBE, HELD_BACK,
    HELD_BACK_ROWS, READ_PROBE, SOCKET_PROBE, WRITE_PROBE,
};

/// A Unix socket server that answers every connection with
/// [`GREETING`].
///
/// The thread runs until the test ends. It holds the listener, so the
/// socket stays in the directory for the whole run.
pub(crate) struct Server {
    stop: Arc<AtomicBool>,
    path: PathBuf,
}

impl Server {
    /// Bind a server at `path`.
    ///
    /// # Errors
    /// Returns an error if the socket cannot be bound.
    fn start(path: &Path) -> std::io::Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let listener = UnixListener::bind(path)?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if flag.load(Ordering::Relaxed) {
                    break;
                }
                if let Ok(mut s) = stream {
                    // The client can close first; the test reads the
                    // result, so a failed write needs no report.
                    let _ = s.write_all(format!("{GREETING}\n").as_bytes());
                }
            }
        });
        Ok(Self {
            stop,
            path: path.to_path_buf(),
        })
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Wake the thread one time, so it sees the flag and ends.
        let _ = std::os::unix::net::UnixStream::connect(&self.path);
    }
}

/// A pentd in the foreground for one test. It keeps the refusals of a
/// run after the run ends, so `pent denials` can show them.
pub(crate) struct Pentd(Child);

impl Pentd {
    /// Start pentd with the runtime directory of `env`, and wait until
    /// it listens.
    ///
    /// # Errors
    /// Returns an error if pentd cannot start or never listens.
    pub(crate) fn start(env: &TestEnv) -> Result<Self, BoxError> {
        let child = env
            .command(&["daemon"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let pentd = Self(child);
        let socket = env.runtime.join("pent/pentd.sock");
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
                return Ok(pentd);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Err(format!("pentd never listened on {}", socket.display()).into())
    }
}

impl Drop for Pentd {
    fn drop(&mut self) {
        // The child can be gone already; the error does not matter here.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Make the file, the link or the socket that `case` needs.
///
/// Returns the server when the case uses a Unix socket.
pub(crate) fn prepare(case: &FsCase, env: &TestEnv) -> Result<Option<Server>, BoxError> {
    if let Some((link, target)) = case.symlink {
        let target = env.home.join(target);
        if let Some(dir) = target.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&target, file_body())?;
        let link = env.home.join(link);
        if link.symlink_metadata().is_ok() {
            std::fs::remove_file(&link)?;
        }
        std::os::unix::fs::symlink(&target, &link)?;
    }
    let path = resolve(&env.home, &env.ws, case.target);
    if case.access == Access::UnixSocket {
        return Ok(Some(Server::start(&path)?));
    }
    if case.make_in_run || case.symlink.is_some() {
        return Ok(None);
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(&path, file_body())?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
    Ok(None)
}

/// What one run of a row gives: the verdict of the kernel, true when
/// pent warned that it does not apply a rule, and the output.
pub(crate) struct Run {
    pub(crate) verdict: Verdict,
    pub(crate) held_back: bool,
    pub(crate) output: String,
}

/// Run one row and return what the kernel did.
pub(crate) fn kernel_verdict(case: &FsCase) -> Result<Run, BoxError> {
    let env = TestEnv::new()?;
    // A socket with no rule would ask a question; without pentd it
    // gets the refusal at once (RN-8).
    env.block_pentd()?;
    // A path with `..` leaves the home directory; the parent must
    // exist before the run.
    std::fs::create_dir_all(&env.root)?;
    let targets = rule_targets(case, &env)?;
    let server = prepare(case, &env)?;
    let path = resolve(&env.home, &env.ws, case.target);
    let run = probe(&env, &targets, case.access, &path);
    drop(server);
    let run = run?;
    assert!(
        run.output.contains(RAN),
        "{}: the child did not run, so the row proves nothing:\n{}",
        case.id,
        run.output
    );
    Ok(run)
}

/// Write the rules `targets`, run the probe of `access` on `path`, and
/// return what the kernel did.
pub(crate) fn probe(
    env: &TestEnv,
    targets: &[String],
    access: Access,
    path: &Path,
) -> Result<Run, BoxError> {
    install(env, targets)?;
    let text = path.to_string_lossy().into_owned();
    let command: Vec<&str> = match access {
        Access::Read => vec!["sh", "-c", READ_PROBE, "p", &text],
        Access::Write => vec!["sh", "-c", WRITE_PROBE, "p", &text],
        Access::Execute => vec!["sh", "-c", EXEC_PROBE, "p", &text],
        Access::UnixSocket => vec!["python3", "-c", SOCKET_PROBE, &text],
    };
    let out = env.pent(&run_args(&[], &command))?;
    let combined = format!("{}{}", stdout(&out), stderr(&out));
    let verdict = match access {
        Access::Read => yes_no(combined.contains(MARKER)),
        Access::Execute => yes_no(combined.contains(EXECUTED)),
        Access::UnixSocket => yes_no(combined.contains(GREETING)),
        // Only a write that reaches the host counts. The host file is
        // the only honest answer.
        Access::Write => {
            let host = std::fs::read_to_string(path).unwrap_or_default();
            yes_no(host.contains(WROTE))
        }
    };
    Ok(Run {
        verdict,
        held_back: stderr(&out).contains(HELD_BACK),
        output: format!("rules {targets:?}\n{combined}"),
    })
}

/// `Allow` for true, `Deny` for false.
pub(crate) fn yes_no(allowed: bool) -> Verdict {
    if allowed {
        Verdict::Allow
    } else {
        Verdict::Deny
    }
}

/// Run `cases` and fail with the full list of the rows that disagree.
pub(crate) fn run_rows(test: &str, cases: &[&FsCase]) -> TestResult {
    let mut wrong = Vec::new();
    for case in cases {
        let want = rule_verdict(case);
        let run = kernel_verdict(case)?;
        if run.verdict != want {
            wrong.push(format!(
                "  {}: the rules say {}, the kernel says {}\n{}",
                case.id,
                want.word(),
                run.verdict.word(),
                run.output
            ));
        }
        // A rule that pent does not apply makes a denial for the wrong
        // reason. Only a row of HELD_BACK_ROWS may have one, and each
        // row of it must have one.
        let want_held_back = HELD_BACK_ROWS.iter().any(|(id, _)| *id == case.id);
        if run.held_back != want_held_back {
            wrong.push(format!(
                "  {}: pent {} that it does not apply a rule, and \
                     HELD_BACK_ROWS {} the row\n{}",
                case.id,
                if run.held_back { "said" } else { "did not say" },
                if want_held_back {
                    "holds"
                } else {
                    "does not hold"
                },
                run.output
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{test}: the rules and the kernel disagree on {} of {} rows:\n{}",
        wrong.len(),
        cases.len(),
        wrong.join("\n")
    );
    Ok(())
}

/// Return true when the host can run every row.
pub(crate) fn ready(test: &str) -> bool {
    have_tools(test, &["sh", "cat", "dirname", "python3"]) && sandbox_ready(test)
}
