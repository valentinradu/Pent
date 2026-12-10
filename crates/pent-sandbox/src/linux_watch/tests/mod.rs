//! The unit tests of the seccomp supervisor, and the helpers that the
//! end-to-end tests share.

use super::filter::*;
use super::notif::*;
use super::parse::*;
use super::workers::*;
use crate::linux_unixconn::UnixAddr;
use crate::SandboxConfig;
use serial_test::serial;
use std::path::{Path, PathBuf};
use std::time::Duration;

mod filter;
mod parse;
mod unix_connect;
mod unix_send;
mod workers;

type TestResult = Result<(), Box<dyn std::error::Error>>;

// ── End-to-end ─────────────────────────────────────────────────────────

/// Return true if this host permits a user namespace, a mount namespace
/// and a seccomp listener for an unprivileged process.
fn recorder_available() -> bool {
    let prog = [stmt(BPF_RET_K, SECCOMP_RET_ALLOW)];
    // SAFETY: the child uses only raw system calls and `_exit`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return false;
    }
    if pid == 0 {
        // SAFETY: raw system calls in the forked child, then `_exit`.
        unsafe {
            if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) != 0 {
                libc::_exit(1);
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                libc::_exit(2);
            }
            let fprog = libc::sock_fprog {
                len: 1,
                filter: prog.as_ptr().cast_mut(),
            };
            let fd = libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
                std::ptr::addr_of!(fprog),
            );
            libc::_exit(if fd < 0 { 3 } else { 0 });
        }
    }
    let mut status = 0;
    // SAFETY: wait for the child that this function forked.
    let ret = unsafe { libc::waitpid(pid, &mut status, 0) };
    ret == pid && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
}

struct Setup {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
    config: SandboxConfig,
}

fn setup() -> Result<Option<Setup>, Box<dyn std::error::Error>> {
    if !recorder_available() {
        crate::test_support::skip("user namespaces or seccomp listeners are not available");
        return Ok(None);
    }
    let mut env = crate::build_env(&[]);
    let tmp = tempfile::tempdir()?;
    let dir = std::fs::canonicalize(tmp.path())?;
    env.insert("T".to_string(), dir.to_string_lossy().into_owned());
    let config = SandboxConfig::new(dir.clone(), crate::system_default_paths(), dir.clone())
        .with_env(env)
        .with_network(crate::NetworkMode::Unrestricted);
    Ok(Some(Setup {
        _tmp: tmp,
        dir,
        config,
    }))
}

/// A sandbox that runs `python3` with the allowlist `sockets`. The
/// probe writes its result to `<dir>/out`, because the child keeps the
/// standard streams of the test process.
fn python_sandbox(s: &Setup, sockets: Vec<PathBuf>) -> Option<(SandboxConfig, PathBuf)> {
    if crate::check_availability().is_err() {
        crate::test_support::skip("Landlock is not available");
        return None;
    }
    let path_env = s.config.env.get("PATH").cloned().unwrap_or_default();
    let Some(py) = crate::find_in_path("python3", &path_env) else {
        crate::test_support::skip("no python3 in PATH");
        return None;
    };
    let mut config = s.config.clone();
    config.unix_sockets = sockets;
    Some((config, py))
}

/// Run `script` with `python3` under the sandbox and return the text
/// that the script wrote to `<dir>/out`.
fn run_probe(
    s: &Setup,
    config: &SandboxConfig,
    py: &Path,
    script: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let out = s.dir.join("out");
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_file(&out);
    let file = s.dir.join("probe.py");
    std::fs::write(&file, script)?;
    let args = vec![
        "-I".to_string(),
        file.to_string_lossy().into_owned(),
        out.to_string_lossy().into_owned(),
    ];
    let mut child = crate::spawn_sandboxed(config, &py.to_string_lossy(), &args)?;
    child.child.wait()?;
    Ok(std::fs::read_to_string(&out).unwrap_or_default())
}

/// The body of one probe: connect, and write the result to the file.
fn probe_script(kind: &str, target: &str) -> String {
    format!(
        "import socket, sys\n\
             out = open(sys.argv[1], 'w')\n\
             try:\n\
             \x20   s = socket.socket(socket.AF_UNIX, socket.{kind})\n\
             \x20   s.settimeout(5)\n\
             \x20   s.connect({target})\n\
             \x20   s.sendall(b'PING')\n\
             \x20   out.write('OK ' + repr(s.recv(32)))\n\
             except OSError as e:\n\
             \x20   out.write('ERR %d' % (e.errno or 0))\n\
             out.close()\n"
    )
}

/// The body of one datagram probe: `sendto` to a path, and the result
/// in the file.
fn sendto_script(target: &str) -> String {
    format!(
        "import socket, sys\n\
             out = open(sys.argv[1], 'w')\n\
             s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)\n\
             try:\n\
             \x20   n = s.sendto(b'PING', {target})\n\
             \x20   out.write('OK %d' % n)\n\
             except OSError as e:\n\
             \x20   out.write('ERR %d' % (e.errno or 0))\n\
             out.close()\n"
    )
}
