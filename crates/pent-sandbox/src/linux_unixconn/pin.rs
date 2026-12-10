//! The socket file that the supervisor pins with an `O_PATH` descriptor,
//! and the sockets that the sandbox made in its private directories.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use super::errno;

/// A socket file that the supervisor holds with an `O_PATH` descriptor.
///
/// The supervisor opens the canonical path at the time of the decision and
/// connects later through `/proc/self/fd/<n>`, as systemd does for a long
/// path. The kernel follows the descriptor to the inode of the socket, so a
/// change of the path after the decision (a directory that the program
/// swaps for a symbolic link while a question waits) has no effect: the
/// connection goes to the socket that the decision named.
#[derive(Debug)]
pub(crate) struct PinnedSocket {
    /// The `O_PATH` descriptor of the socket file.
    fd: OwnedFd,
}

impl PinnedSocket {
    /// Open the canonical path `path` of a socket file.
    ///
    /// The open does not follow a symbolic link at the last component, and
    /// the descriptor must lead back to `path` itself, so a change of a
    /// directory between the canonical form and the open is refused.
    ///
    /// # Errors
    /// Returns the error number for the child: the error of `open(2)`,
    /// `ECONNREFUSED` when the file is not a socket, and `EACCES` when the
    /// descriptor does not lead back to `path`.
    pub(crate) fn open(path: &Path) -> Result<Self, i32> {
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::FileTypeExt as _;
        let c_path =
            std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
        // SAFETY: open(2) with a NUL-terminated string. `O_PATH` opens the
        // inode only; it reads nothing and connects to nothing.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let raw = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(errno());
        }
        // SAFETY: `raw` is a new descriptor that nothing else owns.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let pinned = Self {
            fd: unsafe { OwnedFd::from_raw_fd(raw) },
        };
        let here = pinned.proc_path();
        if std::fs::read_link(&here).ok().as_deref() != Some(path) {
            return Err(libc::EACCES);
        }
        let is_socket = std::fs::metadata(&here).is_ok_and(|m| m.file_type().is_socket());
        if !is_socket {
            return Err(libc::ECONNREFUSED);
        }
        Ok(pinned)
    }

    /// The path that reaches the pinned socket in this process.
    pub(crate) fn proc_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.fd.as_raw_fd()))
    }
}

/// The socket at `path` in the view of the task `tid`, when the sandbox
/// itself made it in one of its private directories (`private`, the paths
/// of `PRIVATE_DIRS`).
///
/// The private directories are tmpfs mounts of the mount namespace of the
/// child, so only a process of the sandbox can make a socket there: the
/// forkserver of Python's `multiprocessing`, `tmux`, the control socket of
/// `ssh`. The allowlist compares paths on the host, where such a socket
/// does not exist, so without this check the child could not reach its own
/// socket.
///
/// The check opens the path below `/proc/<tid>/root` (or `/proc/<tid>/cwd`
/// for a relative path) with `O_PATH` and keeps the descriptor. It takes
/// the socket only when its device is the device of a private directory of
/// the child and not the device of the same directory on the host, so that
/// directory is a private mount. A path that pent binds back from the host
/// has the device of the host, and a link that leads out of the sandbox
/// lands on a device of the host: both go to the allowlist as before. The
/// connection goes through the descriptor, so a change of the path after
/// the check has no effect.
pub(crate) fn private_socket<'a>(
    tid: u32,
    path: &Path,
    private: impl IntoIterator<Item = &'a str>,
) -> Option<PinnedSocket> {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    let root = PathBuf::from(format!("/proc/{tid}/root"));
    let inside = match path.strip_prefix("/") {
        Ok(rel) => root.join(rel),
        Err(_) => PathBuf::from(format!("/proc/{tid}/cwd")).join(path),
    };
    let c_path = std::ffi::CString::new(inside.as_os_str().as_bytes()).ok()?;
    // SAFETY: open(2) with a NUL-terminated string. `O_PATH` opens the
    // inode only; it reads nothing and connects to nothing.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let raw = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if raw < 0 {
        return None;
    }
    // SAFETY: `raw` is a new descriptor that nothing else owns.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let pinned = PinnedSocket {
        fd: unsafe { OwnedFd::from_raw_fd(raw) },
    };
    let meta = std::fs::metadata(pinned.proc_path()).ok()?;
    if !meta.file_type().is_socket() {
        return None;
    }
    let dev = meta.dev();
    let is_private = private.into_iter().any(|dir| {
        let Ok(rel) = Path::new(dir).strip_prefix("/") else {
            return false;
        };
        let child = std::fs::metadata(root.join(rel)).map(|m| m.dev()).ok();
        let host = std::fs::metadata(dir).map(|m| m.dev()).ok();
        child == Some(dev) && host != Some(dev)
    });
    is_private.then_some(pinned)
}
