//! The tests of the FUSE server, with their shared helpers: a real tree,
//! a mount in a child and a shell script that runs in it.

mod caches;
mod operations;
mod policy;
mod units;

use super::dirs::Lookup;
use super::mount::OptionBuf;
use super::session::{keep_large_buffers_in_mmap, serve_tree};
use super::sys::{component, lock, time_of, timespec_of};
use super::{mount_fuse, serve, AreaPolicy, Caller, FileContext, FuseTree, Tree};
use fuser::{Errno, INodeNo, RenameFlags, TimeOrNow};
use std::collections::HashMap;
use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The steps of a child before it can mount: a user namespace and a
/// mount namespace, and identity maps. Async-signal-safe.
fn enter_namespaces(uid_map: &[u8], gid_map: &[u8]) -> std::io::Result<()> {
    // SAFETY: unshare(2) with integer flags.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    crate::linux::write_proc_file(c"/proc/self/setgroups", b"deny")?;
    crate::linux::write_proc_file(c"/proc/self/gid_map", gid_map)?;
    crate::linux::write_proc_file(c"/proc/self/uid_map", uid_map)
}

fn ids() -> (u32, u32, Vec<u8>, Vec<u8>) {
    // SAFETY: getuid/getgid have no preconditions.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let uid_map = format!("{uid} {uid} 1\n").into_bytes();
    let gid_map = format!("{gid} {gid} 1\n").into_bytes();
    (uid, gid, uid_map, gid_map)
}

/// Return true if this host lets an unprivileged process mount FUSE in
/// a user namespace.
pub(crate) fn fuse_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        let Ok(dir) = tempfile::tempdir() else {
            return false;
        };
        let Ok(target) = CString::new(dir.path().as_os_str().as_bytes()) else {
            return false;
        };
        let (uid, gid, uid_map, gid_map) = ids();
        // SAFETY: the child uses only raw system calls and `_exit`.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return false;
        }
        if pid == 0 {
            let ok = enter_namespaces(&uid_map, &gid_map).is_ok()
                // SAFETY: `target` names a directory.
                && unsafe { mount_fuse(&target, uid, gid) }.is_ok();
            // SAFETY: end the child at once.
            unsafe { libc::_exit(if ok { 0 } else { 1 }) };
        }
        let mut status = 0;
        // SAFETY: wait for the child that this function forked.
        let ret = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        ret == pid && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
    })
}

/// A real tree and an empty mount point.
struct Trees {
    _tmp: tempfile::TempDir,
    real: PathBuf,
    mnt: PathBuf,
    /// A lookup of this name waits this long (see `Tree::slow_lookup`).
    slow_lookup: Option<(OsString, Duration)>,
    /// The count of the lookups of each name (see `Tree::lookups_seen`).
    lookups_seen: Option<Arc<Mutex<HashMap<OsString, u32>>>>,
    /// The count of the `READ` requests (see `Tree::reads_seen`).
    reads_seen: Option<Arc<AtomicU64>>,
    /// See `Tree::make_after_open`.
    make_after_open: Option<(OsString, PathBuf)>,
    /// See `Tree::lose_events`.
    lose_events: Option<Arc<std::sync::atomic::AtomicU8>>,
}

fn trees() -> Result<Option<Trees>, Box<dyn std::error::Error>> {
    if !fuse_available() {
        let reason = "no unprivileged FUSE mount in a user namespace";
        // The pipelines set the variable: there a skip is a defect.
        assert!(
            std::env::var_os("PENT_REQUIRE_ALL_TESTS").is_none(),
            "the test does not run, and PENT_REQUIRE_ALL_TESTS is set: {reason}"
        );
        eprintln!("skip: {reason}");
        return Ok(None);
    }
    let tmp = tempfile::tempdir()?;
    let base = std::fs::canonicalize(tmp.path())?;
    let (real, mnt) = (base.join("real"), base.join("mnt"));
    std::fs::create_dir(&real)?;
    std::fs::create_dir(&mnt)?;
    Ok(Some(Trees {
        _tmp: tmp,
        real,
        mnt,
        slow_lookup: None,
        lookups_seen: None,
        reads_seen: None,
        make_after_open: None,
        lose_events: None,
    }))
}

/// Run `script` with `sh` in a child that mounts the FUSE tree of
/// `t.real` on `t.mnt`. The script finds the mount in `$M`. The
/// function also checks that the session ends cleanly.
fn run_sh(t: &Trees, script: &str) -> Result<Output, Box<dyn std::error::Error>> {
    run_sh_with(t, script, || Ok(()))
}

/// [`run_sh`], and `host` runs on the host while the script runs.
fn run_sh_with(
    t: &Trees,
    script: &str,
    host: impl FnOnce() -> Result<(), Box<dyn std::error::Error>>,
) -> Result<Output, Box<dyn std::error::Error>> {
    // The first `GETATTR` of the root, as the module documentation says.
    let script = format!("stat \"$M\" > /dev/null || exit 99\n{script}");
    run_raw(t, &script, host)
}

/// [`run_sh_with`] without the first `stat` of the root.
fn run_raw(
    t: &Trees,
    script: &str,
    host: impl FnOnce() -> Result<(), Box<dyn std::error::Error>>,
) -> Result<Output, Box<dyn std::error::Error>> {
    let (uid, gid, uid_map, gid_map) = ids();
    let root = OwnedFd::from(File::open(&t.real)?);
    let target = CString::new(t.mnt.as_os_str().as_bytes())?;
    let (ours, theirs) = crate::linux_fdpass::seqpacket_pair()?;
    let sock = theirs.as_raw_fd();
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg(script)
        .env("M", &t.mnt)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: the hook uses only async-signal-safe system calls; the
    // maps and the path were made before the fork.
    unsafe {
        cmd.pre_exec(move || {
            enter_namespaces(&uid_map, &gid_map)?;
            let fd = mount_fuse(&target, uid, gid)?;
            crate::linux_fdpass::send_fds(sock, &[fd])?;
            libc::close(fd);
            Ok(())
        });
    }
    let child = cmd.spawn()?;
    drop(theirs);
    let Some(mut fds) = crate::linux_fdpass::recv_fds(&ours)? else {
        return Err(format!(
            "the child sent no descriptor: {:?}",
            child.wait_with_output()?
        )
        .into());
    };
    let dev = fds.pop().ok_or("no descriptor")?;
    let hooked = t.slow_lookup.is_some()
        || t.lookups_seen.is_some()
        || t.reads_seen.is_some()
        || t.make_after_open.is_some()
        || t.lose_events.is_some();
    let server = if !hooked {
        serve(dev, root, None)?
    } else {
        let mut tree = Tree::new(root, None)?;
        tree.slow_lookup.clone_from(&t.slow_lookup);
        tree.lookups_seen.clone_from(&t.lookups_seen);
        tree.reads_seen.clone_from(&t.reads_seen);
        tree.make_after_open.clone_from(&t.make_after_open);
        tree.lose_events.clone_from(&t.lose_events);
        let tree = Arc::new(tree);
        serve_tree(dev, FuseTree::of(tree))?
    };
    let hosted = host();
    // A script that hangs (for example a listing that never ends) must
    // fail the test, not hang it.
    let pid = libc::pid_t::try_from(child.id())?;
    let (out_tx, out_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        // The receiver can be gone after a timeout.
        let _ = out_tx.send(child.wait_with_output());
    });
    let out = match out_rx.recv_timeout(Duration::from_secs(30)) {
        Ok(out) => out?,
        Err(_) => {
            // SAFETY: kill(2) on our own child, which has not been
            // reaped: the wait thread still waits for it.
            unsafe { libc::kill(pid, libc::SIGKILL) };
            return Err("the script did not end in 30 s".into());
        }
    };
    hosted?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        // The receiver can be gone after a timeout.
        let _ = tx.send(server.wait().map_err(|e| e.to_string()));
    });
    match rx.recv_timeout(Duration::from_secs(10)) {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(format!("the session failed: {e}").into()),
        Err(_) => return Err("the session did not end".into()),
    }
    if !out.status.success() {
        return Err(format!(
            "sh failed: {}\nstdout: {}\nstderr: {}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(out)
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn mode(path: &Path) -> Result<u32, std::io::Error> {
    Ok(std::fs::symlink_metadata(path)?.permissions().mode() & 0o7777)
}
