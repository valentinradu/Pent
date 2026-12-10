//! The shared helpers of the tests of pentd: the runtime directory of a
//! test, the start and the end of a process, and the code of an open
//! question.

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use crate::common;
use crate::common::e2e::stdout;
use crate::common::PENT;

/// The linger time of each pentd in these tests.
pub(crate) const LINGER_MS: &str = "200";

/// The time limit for each wait.
pub(crate) const WAIT: Duration = Duration::from_secs(10);

/// A private runtime directory for one test, as `XDG_RUNTIME_DIR`.
pub(crate) struct Runtime {
    dir: tempfile::TempDir,
}

impl Runtime {
    pub(crate) fn new() -> std::io::Result<Self> {
        let dir = tempfile::Builder::new().prefix("pd").tempdir_in("/tmp")?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        Ok(Self { dir })
    }

    pub(crate) fn xdg(&self) -> &Path {
        self.dir.path()
    }

    pub(crate) fn pent_dir(&self) -> PathBuf {
        self.dir.path().join("pent")
    }

    pub(crate) fn socket(&self) -> PathBuf {
        self.pent_dir().join("pentd.sock")
    }

    /// A `pent` command with this runtime directory.
    pub(crate) fn pent(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(PENT);
        cmd.args(args);
        self.apply(&mut cmd);
        cmd
    }

    /// Give `cmd` this runtime directory, the linger, and no stdio.
    pub(crate) fn apply<'a>(&self, cmd: &'a mut Command) -> &'a mut Command {
        cmd.env("XDG_RUNTIME_DIR", self.xdg())
            .env("PENTD_LINGER_MS", LINGER_MS)
            .env_remove("LISTEN_PID")
            .env_remove("LISTEN_FDS")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
    }

    /// Return true when a connection to the socket works before the limit.
    pub(crate) fn wait_for_socket(&self) -> bool {
        let deadline = Instant::now() + WAIT;
        while Instant::now() < deadline {
            if UnixStream::connect(self.socket()).is_ok() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// Connect and send a plain message (`watch`): each live connection
    /// holds pentd (PD-6), also one that is no session. A run holds pentd
    /// the same way, through its own tests.
    pub(crate) fn hold(&self) -> std::io::Result<UnixStream> {
        let mut stream = UnixStream::connect(self.socket())?;
        let line = pent_rules::Message::Watch
            .encode_line()
            .map_err(std::io::Error::other)?;
        stream.write_all(line.as_bytes())?;
        Ok(stream)
    }
}

/// Wait for the end of `child` until `limit`. Returns `None` when the child
/// still runs.
pub(crate) fn wait_exit(child: &mut Child, limit: Duration) -> std::io::Result<Option<ExitStatus>> {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Send `signal` to `child`.
pub(crate) fn signal(child: &Child, signal: i32) -> std::io::Result<()> {
    let pid = i32::try_from(child.id()).map_err(std::io::Error::other)?;
    // SAFETY: `kill` takes two integers and has no memory effects.
    if unsafe { libc::kill(pid, signal) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Stop `child` at the end of a test, also when the test fails.
pub(crate) struct Reap(pub(crate) Child);

impl Drop for Reap {
    fn drop(&mut self) {
        // The child can be gone already; the error does not matter here.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A pentd in the foreground with its own state directory.
pub(crate) fn pentd(rt: &Runtime, state: &Path, args: &[&str]) -> std::io::Result<Reap> {
    let mut cmd = rt.pent(args);
    cmd.env("XDG_STATE_HOME", state).env("HOME", state);
    Ok(Reap(cmd.spawn()?))
}

/// The code of the open question whose request has the text `request`
/// (as `localhost 5432`), as soon as pentd has it.
pub(crate) fn question_for(rt: &Runtime, request: &str) -> Result<String, common::e2e::BoxError> {
    let deadline = Instant::now() + WAIT;
    loop {
        let out = rt
            .pent(&["questions", "--json"])
            .stdout(Stdio::piped())
            .output()?;
        let found = stdout(&out).lines().find_map(|line| {
            let question: pent_rules::Question = serde_json::from_str(line).ok()?;
            (question.ask.request.to_string() == request).then(|| question.id.to_string())
        });
        if let Some(code) = found {
            return Ok(code);
        }
        if Instant::now() >= deadline {
            return Err(format!("no question for {request}").into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
