//! The start of pentd: the start in the foreground, the lock between two
//! starts, the holds, and the end after the last hold.

use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::common::e2e::TestResult;
use crate::common::PENT;
use crate::support::{signal, wait_exit, Reap, Runtime, WAIT};

#[test]
fn a_foreground_pentd_has_a_private_socket_and_stops_on_a_signal() -> TestResult {
    let rt = Runtime::new()?;
    let mut pentd = Reap(rt.pent(&["daemon"]).spawn()?);
    assert!(rt.wait_for_socket(), "pentd never listened");

    let mode = |p: &Path| -> std::io::Result<u32> {
        Ok(std::fs::metadata(p)?.permissions().mode() & 0o777)
    };
    assert_eq!(mode(&rt.pent_dir())?, 0o700);
    assert_eq!(mode(&rt.socket())?, 0o600);
    assert_eq!(mode(&rt.pent_dir().join("pentd.lock"))?, 0o600);

    // A foreground pentd holds itself: it does not stop after the linger.
    std::thread::sleep(Duration::from_millis(600));
    assert!(pentd.0.try_wait()?.is_none(), "a foreground pentd stopped");

    signal(&pentd.0, libc::SIGTERM)?;
    let status = wait_exit(&mut pentd.0, WAIT)?;
    assert!(status.is_some_and(|s| s.success()), "{status:?}");
    assert!(!rt.socket().exists(), "pentd left its socket");
    Ok(())
}

#[test]
fn two_starts_at_the_same_time_give_one_pentd() -> TestResult {
    let rt = Runtime::new()?;
    let mut a = rt.pent(&["daemon"]);
    let mut b = rt.pent(&["daemon"]);
    a.stderr(Stdio::piped());
    b.stderr(Stdio::piped());
    let mut a = Reap(a.spawn()?);
    let mut b = Reap(b.spawn()?);
    assert!(rt.wait_for_socket(), "no pentd listened");

    // One of the two stops at once with an error; the other serves.
    let deadline = Instant::now() + WAIT;
    let (loser, winner) = loop {
        if a.0.try_wait()?.is_some() {
            break (&mut a, &mut b);
        }
        if b.0.try_wait()?.is_some() {
            break (&mut b, &mut a);
        }
        assert!(Instant::now() < deadline, "both pentd processes still run");
        std::thread::sleep(Duration::from_millis(20));
    };
    let status = loser.0.wait()?;
    assert!(!status.success(), "the second pentd must fail");
    let mut err = String::new();
    if let Some(mut stderr) = loser.0.stderr.take() {
        stderr.read_to_string(&mut err)?;
    }
    assert!(err.contains("pentd runs already (pid "), "{err}");
    assert!(winner.0.try_wait()?.is_none(), "the first pentd stopped");
    assert!(rt.hold().is_ok());
    Ok(())
}

#[test]
fn a_spawned_pentd_stops_after_the_last_hold() -> TestResult {
    let rt = Runtime::new()?;

    // With no hold at all, a spawned pentd stops after the linger.
    let mut alone = Reap(rt.pent(&["daemon", "--spawned"]).spawn()?);
    let status = wait_exit(&mut alone.0, WAIT)?;
    assert!(status.is_some_and(|s| s.success()), "{status:?}");

    let mut pentd = Reap(rt.pent(&["daemon", "--spawned"]).spawn()?);
    let first = loop {
        if let Ok(stream) = rt.hold() {
            break stream;
        }
        assert!(pentd.0.try_wait()?.is_none(), "pentd stopped before a hold");
        std::thread::sleep(Duration::from_millis(10));
    };
    let second = rt.hold()?;
    std::thread::sleep(Duration::from_millis(600));
    assert!(
        pentd.0.try_wait()?.is_none(),
        "pentd stopped with two holds"
    );

    drop(first);
    std::thread::sleep(Duration::from_millis(600));
    assert!(pentd.0.try_wait()?.is_none(), "pentd stopped with one hold");

    drop(second);
    let status = wait_exit(&mut pentd.0, WAIT)?;
    assert!(status.is_some_and(|s| s.success()), "{status:?}");
    assert!(!rt.socket().exists(), "pentd left its socket");
    Ok(())
}

#[test]
fn a_crash_of_a_holder_ends_its_hold() -> TestResult {
    let rt = Runtime::new()?;
    let mut pentd = Reap(rt.pent(&["daemon", "--spawned"]).spawn()?);
    let stream = loop {
        if let Ok(stream) = rt.hold() {
            break stream;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    // The connection goes to a child process, as its stdin, and the test
    // drops its own copy. Thus only the child holds pentd.
    let mut holder = Reap(
        Command::new("sleep")
            .arg("60")
            .stdin(Stdio::from(std::os::fd::OwnedFd::from(stream)))
            .spawn()?,
    );
    std::thread::sleep(Duration::from_millis(600));
    assert!(pentd.0.try_wait()?.is_none(), "pentd stopped with a hold");

    signal(&holder.0, libc::SIGKILL)?;
    holder.0.wait()?;
    let status = wait_exit(&mut pentd.0, WAIT)?;
    assert!(status.is_some_and(|s| s.success()), "{status:?}");
    Ok(())
}

#[test]
fn two_spawned_starts_give_one_server_and_the_second_stops_in_silence() -> TestResult {
    let rt = Runtime::new()?;
    let mut a = Reap(rt.pent(&["daemon", "--spawned"]).spawn()?);
    let _hold = loop {
        if let Ok(stream) = rt.hold() {
            break stream;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let mut b = Reap(rt.pent(&["daemon", "--spawned"]).spawn()?);
    // The second waits for the lock, then stops with success.
    let status = wait_exit(&mut b.0, WAIT)?;
    assert!(status.is_some_and(|s| s.success()), "{status:?}");
    assert!(a.0.try_wait()?.is_none(), "the first pentd stopped");
    assert!(rt.hold().is_ok(), "the first pentd does not serve");
    Ok(())
}

#[test]
fn an_activated_pentd_waits_for_the_lock_of_a_pentd_that_stops() -> TestResult {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::process::CommandExt as _;
    let rt = Runtime::new()?;
    let mut spawned = Reap(rt.pent(&["daemon", "--spawned"]).spawn()?);
    let hold = loop {
        if let Ok(stream) = rt.hold() {
            break stream;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    // systemd takes the path while the spawned pentd serves.
    std::fs::remove_file(rt.socket())?;
    let listener = std::os::unix::net::UnixListener::bind(rt.socket())?;
    let fd = listener.as_raw_fd();
    let mut cmd = Command::new("sh");
    cmd.args(["-c", "LISTEN_PID=$$ LISTEN_FDS=1 exec \"$0\" daemon", PENT]);
    rt.apply(&mut cmd);
    // SAFETY: the hook runs in the child after the fork and calls only
    // `dup2` and `fcntl`, which are async-signal-safe.
    unsafe {
        cmd.pre_exec(move || {
            let rc = if fd == 3 {
                libc::fcntl(3, libc::F_SETFD, 0)
            } else {
                libc::dup2(fd, 3)
            };
            if rc < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut activated = Reap(cmd.spawn()?);
    drop(listener);
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        activated.0.try_wait()?.is_none(),
        "the activated pentd must wait for the lock"
    );

    // The spawned pentd stops, and the activated pentd takes the lock.
    drop(hold);
    let status = wait_exit(&mut spawned.0, WAIT)?;
    assert!(status.is_some_and(|s| s.success()), "{status:?}");
    std::thread::sleep(Duration::from_millis(600));
    assert!(
        activated.0.try_wait()?.is_none(),
        "the activated pentd stopped"
    );
    let mut stream = UnixStream::connect(rt.socket())?;
    stream.set_read_timeout(Some(WAIT))?;
    stream.write_all(b"not json\n")?;
    let mut buf = [0_u8; 16];
    assert_eq!(
        stream.read(&mut buf).unwrap_or(0),
        0,
        "the activated pentd does not serve"
    );
    Ok(())
}
