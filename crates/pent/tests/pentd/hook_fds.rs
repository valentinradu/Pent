//! The open files of the notification hook: the hook does not get the
//! socket from systemd.

use std::os::unix::fs::PermissionsExt as _;
use std::process::Command;
use std::time::{Duration, Instant};

use crate::common::e2e::TestResult;
use crate::common::PENT;
use crate::support::{Reap, Runtime, WAIT};
use crate::wire::{port_ask, Client};

#[test]
fn the_hook_does_not_get_the_socket_from_systemd() -> TestResult {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::process::CommandExt as _;
    let rt = Runtime::new()?;
    let home = tempfile::tempdir()?;
    let out = home.path().join("fds");
    let config = home.path().join("config/pent");
    std::fs::create_dir_all(&config)?;
    // The hook lists its open files.
    std::fs::write(
        config.join("pent.toml"),
        format!(
            "[notify]\ncommand = [\"sh\", \"-c\", \"for f in /proc/$$/fd/*; do readlink $f; done > '{}'\"]\n",
            out.display()
        ),
    )?;
    std::fs::create_dir(rt.pent_dir())?;
    std::fs::set_permissions(rt.pent_dir(), std::fs::Permissions::from_mode(0o700))?;
    let listener = std::os::unix::net::UnixListener::bind(rt.socket())?;
    let fd = listener.as_raw_fd();
    let inode = std::fs::read_link(format!("/proc/self/fd/{fd}"))?;
    let mut cmd = Command::new("sh");
    cmd.args(["-c", "LISTEN_PID=$$ LISTEN_FDS=1 exec \"$0\" daemon", PENT]);
    rt.apply(&mut cmd)
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join("config"))
        .env("XDG_STATE_HOME", home.path().join("state"))
        .env("PENT_QUESTION_LIMIT_MS", "300");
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
    let _pentd = Reap(cmd.spawn()?);
    drop(listener);

    let mut session = loop {
        if let Ok(client) = Client::session(&rt, "cargo") {
            break client;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    session.ask(port_ask(5432)?)?;
    let deadline = Instant::now() + WAIT;
    while !out.exists() || std::fs::read_to_string(&out)?.is_empty() {
        assert!(Instant::now() < deadline, "the hook did not run");
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(100));
    let fds = std::fs::read_to_string(&out)?;
    let socket = inode.display().to_string();
    assert!(
        !fds.lines().any(|l| l == socket),
        "the hook has the listening socket {socket}"
    );
    Ok(())
}
