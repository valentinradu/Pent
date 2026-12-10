//! The socket of pentd: a stale socket, a file or a socket of another
//! process at its path, a socket from systemd, and the clients that send
//! bad lines or too many connections.

use std::io::{Read as _, Write as _};
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::common::e2e::TestResult;
use crate::common::PENT;
use crate::support::{signal, wait_exit, Reap, Runtime, WAIT};

#[test]
fn a_stale_socket_of_a_killed_pentd_is_replaced() -> TestResult {
    let rt = Runtime::new()?;
    let mut first = Reap(rt.pent(&["daemon"]).spawn()?);
    assert!(rt.wait_for_socket());
    signal(&first.0, libc::SIGKILL)?;
    first.0.wait()?;
    let meta = std::fs::symlink_metadata(rt.socket())?;
    assert!(meta.file_type().is_socket(), "the stale socket must stay");
    assert!(UnixStream::connect(rt.socket()).is_err());

    let _second = Reap(rt.pent(&["daemon"]).spawn()?);
    assert!(rt.wait_for_socket(), "the second pentd never listened");
    Ok(())
}

#[test]
fn a_file_at_the_socket_path_stops_pentd_and_stays() -> TestResult {
    let rt = Runtime::new()?;
    std::fs::create_dir(rt.pent_dir())?;
    std::fs::set_permissions(rt.pent_dir(), std::fs::Permissions::from_mode(0o700))?;
    std::fs::write(rt.socket(), "keep")?;
    let out = rt.pent(&["daemon"]).stderr(Stdio::piped()).output()?;
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("is not a socket"), "{err}");
    assert_eq!(std::fs::read_to_string(rt.socket())?, "keep");
    Ok(())
}

#[test]
fn a_long_line_or_a_bad_line_closes_the_connection() -> TestResult {
    let rt = Runtime::new()?;
    let _pentd = Reap(rt.pent(&["daemon"]).spawn()?);
    assert!(rt.wait_for_socket());
    for payload in [vec![b'a'; 70 * 1024], b"not json\n".to_vec()] {
        let mut stream = UnixStream::connect(rt.socket())?;
        stream.set_read_timeout(Some(WAIT))?;
        // pentd can close the connection before the whole payload arrives;
        // the read below is the check.
        let _ = stream.write_all(&payload);
        let mut buf = [0_u8; 16];
        let n = stream.read(&mut buf).unwrap_or(0);
        assert_eq!(n, 0, "pentd must close the connection");
    }
    // A good hold still works.
    let mut stream = rt.hold()?;
    stream.set_read_timeout(Some(Duration::from_millis(300)))?;
    let mut buf = [0_u8; 16];
    let read = stream.read(&mut buf);
    assert!(read.is_err(), "pentd closed a valid hold: {read:?}");
    Ok(())
}

#[test]
fn a_socket_from_systemd_is_served_and_kept() -> TestResult {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::process::CommandExt as _;
    let rt = Runtime::new()?;
    std::fs::create_dir(rt.pent_dir())?;
    std::fs::set_permissions(rt.pent_dir(), std::fs::Permissions::from_mode(0o700))?;
    let listener = std::os::unix::net::UnixListener::bind(rt.socket())?;
    let fd = listener.as_raw_fd();

    // systemd sets LISTEN_PID to the PID of the service. `exec` in `sh`
    // keeps the PID, so `$$` is the PID of pentd.
    let mut cmd = Command::new("sh");
    cmd.args(["-c", "LISTEN_PID=$$ LISTEN_FDS=1 exec \"$0\" daemon", PENT]);
    rt.apply(&mut cmd);
    // SAFETY: the hook runs in the child after the fork and calls only
    // `dup2` and `fcntl`, which are async-signal-safe. `fd` stays open in
    // the parent until the spawn returns.
    unsafe {
        cmd.pre_exec(move || {
            // When the listener is fd 3 already, `dup2` does nothing, and
            // the flag `FD_CLOEXEC` must go so the fd survives the exec.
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
    let mut pentd = Reap(cmd.spawn()?);
    drop(listener);

    // The unit holds itself: no stop after the linger.
    std::thread::sleep(Duration::from_millis(600));
    assert!(pentd.0.try_wait()?.is_none(), "an activated pentd stopped");

    // pentd serves the socket: it closes the connection of a bad line.
    let mut stream = UnixStream::connect(rt.socket())?;
    stream.set_read_timeout(Some(WAIT))?;
    stream.write_all(b"not json\n")?;
    let mut buf = [0_u8; 16];
    assert_eq!(stream.read(&mut buf).unwrap_or(0), 0);

    signal(&pentd.0, libc::SIGTERM)?;
    let status = wait_exit(&mut pentd.0, WAIT)?;
    assert!(status.is_some_and(|s| s.success()), "{status:?}");
    assert!(rt.socket().exists(), "pentd removed the socket of systemd");
    Ok(())
}

#[test]
fn pentd_does_not_remove_a_socket_that_another_process_put_at_its_path() -> TestResult {
    let rt = Runtime::new()?;
    let mut pentd = Reap(rt.pent(&["daemon", "--spawned"]).spawn()?);
    let hold = loop {
        if let Ok(stream) = rt.hold() {
            break stream;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    // Another process (for example systemd) takes the path.
    std::fs::remove_file(rt.socket())?;
    let other = std::os::unix::net::UnixListener::bind(rt.socket())?;
    drop(hold);
    let status = wait_exit(&mut pentd.0, WAIT)?;
    assert!(status.is_some_and(|s| s.success()), "{status:?}");
    assert!(
        rt.socket().exists(),
        "pentd removed the socket of another process"
    );
    assert!(UnixStream::connect(rt.socket()).is_ok());
    drop(other);
    Ok(())
}

/// A socket where another process listens, as systemd does with
/// `pentd.socket` before its pentd starts.
fn foreign_listener(rt: &Runtime) -> std::io::Result<std::os::unix::net::UnixListener> {
    std::fs::create_dir_all(rt.pent_dir())?;
    std::fs::set_permissions(rt.pent_dir(), std::fs::Permissions::from_mode(0o700))?;
    std::os::unix::net::UnixListener::bind(rt.socket())
}

#[test]
fn pentd_does_not_take_a_socket_where_another_process_listens() -> TestResult {
    let rt = Runtime::new()?;
    let listener = foreign_listener(&rt)?;
    listener.set_nonblocking(true)?;

    let mut foreground = Reap(rt.pent(&["daemon"]).stderr(Stdio::piped()).spawn()?);
    let status = wait_exit(&mut foreground.0, WAIT)?;
    assert!(
        status.is_some_and(|s| !s.success()),
        "pent daemon must fail at once, not serve: {status:?}"
    );
    let mut err = String::new();
    if let Some(mut stderr) = foreground.0.stderr.take() {
        stderr.read_to_string(&mut err)?;
    }
    assert!(err.contains("another process listens on"), "{err}");

    // A spawned pentd stops in silence: the other process serves.
    let mut spawned = Reap(rt.pent(&["daemon", "--spawned"]).spawn()?);
    let status = wait_exit(&mut spawned.0, WAIT)?;
    assert!(status.is_some_and(|s| s.success()), "{status:?}");

    // The socket is still the one of the other process.
    let _client = UnixStream::connect(rt.socket())?;
    std::thread::sleep(Duration::from_millis(50));
    let mut got = false;
    while listener.accept().is_ok() {
        got = true;
    }
    assert!(got, "the socket of the other process does not work");
    Ok(())
}

#[test]
fn pentd_does_not_spin_at_the_limit_of_file_descriptors() -> TestResult {
    let rt = Runtime::new()?;
    // A small limit of file descriptors: the runtime and the listener use
    // a few, and the connections below use the rest.
    let mut cmd = Command::new("sh");
    cmd.args(["-c", "ulimit -n 24 && exec \"$0\" daemon", PENT]);
    rt.apply(&mut cmd);
    let pentd = Reap(cmd.spawn()?);
    assert!(rt.wait_for_socket(), "pentd never listened");
    let clients: Vec<UnixStream> = (0..40)
        .filter_map(|_| UnixStream::connect(rt.socket()).ok())
        .collect();
    assert!(
        clients.len() > 24,
        "the test needs more connections than fds"
    );

    // The CPU time of pentd in one second. A loop that spins on the error
    // of `accept(2)` uses nearly all of it.
    let ticks = |pid: u32| -> Result<u64, Box<dyn std::error::Error + Send + Sync>> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
        let after = stat.rsplit_once(')').ok_or("bad stat")?.1;
        let fields: Vec<&str> = after.split_whitespace().collect();
        let utime: u64 = fields.get(11).ok_or("no utime")?.parse()?;
        let stime: u64 = fields.get(12).ok_or("no stime")?.parse()?;
        Ok(utime + stime)
    };
    std::thread::sleep(Duration::from_millis(200));
    let before = ticks(pentd.0.id())?;
    std::thread::sleep(Duration::from_secs(1));
    let used = ticks(pentd.0.id())? - before;
    // SAFETY: sysconf has no preconditions.
    let per_second = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) })?;
    assert!(
        used < per_second / 4,
        "pentd used {used} of {per_second} ticks in one second"
    );
    drop(clients);
    Ok(())
}
