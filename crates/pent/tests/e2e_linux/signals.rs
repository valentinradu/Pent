//! `SIGTERM` to pent ends the child and cleans up.

use std::fs;
use std::os::unix::process::ExitStatusExt as _;
use std::process::Stdio;
use std::time::Duration;

use crate::common::e2e::{wait_timeout, TestEnv, TestResult};
use crate::support::{ready, TIMEOUT};

// ── signals ──────────────────────────────────────────────────────────────

/// SIGTERM to pent ends the child, and pent exits like the child:
/// killed by SIGTERM (status 143 in a shell).
#[test]
fn sigterm_ends_the_child_and_cleans_up() -> TestResult {
    if !ready("sigterm", &["sh", "sleep"]) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let settings = env.write_home(".config/app/settings.toml", "a = 1\n")?;
    let settings = settings.to_str().ok_or("the path is not UTF-8")?;
    env.install_rules("sig", &[&format!("write {settings}")])?;
    // A unique argument: the test finds the sleep process by it.
    let nap = format!("300.{}", std::process::id());
    let script = format!("touch started; exec sleep {nap}");
    let mut child = env
        .command(&["run", "-w", "--key", "sig", "--", "sh", "-c", &script])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let pid = child.id();
    let started = env.ws.join("started");
    let deadline = std::time::Instant::now() + TIMEOUT;
    while !started.exists() {
        if let Some(status) = child.try_wait()? {
            return Err(format!("pent exited before the child started: {status:?}").into());
        }
        if std::time::Instant::now() >= deadline {
            // The kill can fail when pent exits now; the wait reaps it.
            let _ = child.kill();
            child.wait()?;
            return Err("the child did not start".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let sleepers = || sleep_processes(&nap);
    let deadline = std::time::Instant::now() + TIMEOUT;
    while sleepers().is_empty() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!sleepers().is_empty(), "the child does not run");

    let pid_i32 = i32::try_from(pid)?;
    // SAFETY: kill() has no memory-safety preconditions. The pid is the
    // pent process of this test, and the test did not reap it yet.
    let rc = unsafe { libc::kill(pid_i32, libc::SIGTERM) };
    assert_eq!(rc, 0, "kill: {}", std::io::Error::last_os_error());
    let status = wait_timeout(&mut child, TIMEOUT)?;
    assert!(
        status.code() == Some(143) || status.signal() == Some(libc::SIGTERM),
        "pent must exit like the child (SIGTERM): {status:?}"
    );
    assert!(sleepers().is_empty(), "the child still runs");
    Ok(())
}

/// The process IDs of the `sleep` processes with the argument `arg`.
fn sleep_processes(arg: &str) -> Vec<u32> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| {
            fs::read(format!("/proc/{pid}/cmdline"))
                .is_ok_and(|c| c.split(|b| *b == 0).any(|part| part == arg.as_bytes()))
        })
        .collect()
}
