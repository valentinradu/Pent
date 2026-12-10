//! The environment of a child process and the wait for its end.

use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, ExitStatus};
use std::time::{Duration, Instant};

use super::BoxError;

/// The environment variables that the tests remove. A proxy setting of the
/// host must not change what the tests see.
pub(super) const REMOVED_VARS: &[&str] = &[
    "PENT_LOG",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
];

/// Make a new session for the child, without a controlling terminal.
///
/// Pent asks its questions on `/dev/tty`. Without a terminal, pent does not
/// ask and never waits for an answer, also when `cargo test` runs in a
/// terminal.
pub(super) fn detach_from_terminal(cmd: &mut Command) {
    // SAFETY: setsid() is async-signal-safe and has no memory-safety
    // preconditions. It runs in the child between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// Remove the variables of [`REMOVED_VARS`] from `cmd`.
pub(super) fn clean_env(cmd: &mut Command) -> &mut Command {
    for var in REMOVED_VARS {
        cmd.env_remove(var);
    }
    cmd
}

/// Wait until `child` exits.
///
/// # Errors
/// Returns an error after `timeout`. The child is then killed.
pub fn wait_timeout(child: &mut Child, timeout: Duration) -> Result<ExitStatus, BoxError> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            // The kill can fail when the child exits now; the wait reaps it.
            let _ = child.kill();
            child.wait()?;
            return Err(format!("the process did not exit after {timeout:?}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}
