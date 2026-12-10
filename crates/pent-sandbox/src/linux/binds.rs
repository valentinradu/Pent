//! The binds that restore a path inside a private tmpfs. The child opens
//! each source before the tmpfs hides it, and binds it from
//! `/proc/self/fd/<n>`.

use super::mounts::bind_readonly;
use super::raw::{last_err, write_stderr_static};
use std::ffi::{CStr, CString};
use std::sync::atomic::{AtomicI32, Ordering};

/// The access that a private bind gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BindAccess {
    /// The mount keeps the access of the source.
    ReadWrite,
    /// A remount makes the mount read-only.
    ReadOnly,
}

/// What the child does when a private bind fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OnFailure {
    /// The spawn fails.
    Stop,
    /// The child writes a message and continues.
    Warn,
}

/// What the child makes at the mount point of a private bind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BindKind {
    /// Make a directory and bind the source on it.
    Directory,
    /// Make an empty file and bind the source on it.
    File,
    /// Make an empty directory with this mode and bind nothing. This keeps
    /// `TMPDIR` and `XDG_RUNTIME_DIR` usable inside the private tmpfs.
    EmptyDirectory(libc::mode_t),
    /// Make the parent directories only. The program creates the path
    /// itself.
    ParentsOnly,
}

/// One tmpfs that covers a directory of the host.
#[derive(Debug)]
pub(super) struct PrivateMount {
    /// The mount point.
    pub(super) target: CString,
    /// The mount data (see
    /// [`PrivateDir::data`](super::private::PrivateDir::data)).
    pub(super) data: &'static CStr,
}

/// The modes that the child sets on a mount point and on the directories
/// above it, whatever the umask of the parent is.
#[derive(Debug, Clone, Copy)]
pub(super) struct ForcedMode {
    /// The mode of each directory of [`PrivateBind::parents`].
    pub(super) dir: libc::mode_t,
    /// The mode of the mount point itself.
    pub(super) file: libc::mode_t,
}

/// One mount that the child makes after the private tmpfs mounts.
///
/// The child opens an `O_PATH` descriptor of the source **before** the tmpfs
/// mounts hide it, and binds from `/proc/self/fd/<n>` afterwards. This is the
/// method of bubblewrap.
#[derive(Debug)]
pub(super) struct PrivateBind {
    /// The source of the mount.
    pub(super) source: CString,
    /// The descriptor of the source. The parent only makes the slot; the
    /// child opens the descriptor and stores it here.
    pub(super) source_fd: AtomicI32,
    /// The mount point.
    pub(super) target: CString,
    /// The directories to make before the mount point, outermost first.
    pub(super) parents: Vec<CString>,
    /// What the child makes at the mount point.
    pub(super) kind: BindKind,
    /// The access that the mount gives.
    pub(super) access: BindAccess,
    /// What the child does when the mount fails.
    pub(super) on_failure: OnFailure,
    /// The modes that the child sets on the mount point and on the
    /// directories above it. `None` keeps the mode of `mkdir(2)` and of
    /// `open(2)`, which the umask can make narrower. Only the `resolv.conf`
    /// of the proxy sets this field.
    pub(super) forced_mode: Option<ForcedMode>,
}

/// The length of the longest `/proc/self/fd/<n>` path.
pub(super) const FD_PATH_LEN: usize = 32;

/// Write `/proc/self/fd/<fd>` into `buf` and return it.
///
/// A bind mount of a source that a tmpfs now hides goes through this path.
/// Async-signal-safe: the function makes no allocation.
pub(super) fn fd_path(fd: libc::c_int, buf: &mut [u8; FD_PATH_LEN]) -> Option<&CStr> {
    const PREFIX: &[u8] = b"/proc/self/fd/";
    let mut value = usize::try_from(fd).ok()?;
    let mut digits = [0u8; 10];
    let mut count = 0usize;
    loop {
        let digit = u8::try_from(value % 10).ok()?;
        *digits.get_mut(count)? = b'0' + digit;
        count = count.checked_add(1)?;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    let end = PREFIX.len().checked_add(count)?;
    buf.get_mut(..PREFIX.len())?.copy_from_slice(PREFIX);
    for (slot, digit) in buf
        .get_mut(PREFIX.len()..end)?
        .iter_mut()
        .zip(digits.iter().take(count).rev())
    {
        *slot = *digit;
    }
    *buf.get_mut(end)? = 0;
    CStr::from_bytes_with_nul(buf.get(..end.checked_add(1)?)?).ok()
}

/// Where a mount point comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MountPoint {
    /// The child made the path itself, inside a private tmpfs.
    Made,
    /// The path was there already. It belongs to the host, so the child
    /// does not change its mode.
    Found,
}

/// Make the directory `path` with `mode`. A directory that exists already is
/// not an error. Async-signal-safe.
///
/// # Errors
/// Returns the OS error of `mkdir(2)`.
pub(super) fn mkdir_if_missing(path: &CStr, mode: libc::mode_t) -> std::io::Result<MountPoint> {
    // SAFETY: mkdir(2) with a NUL-terminated string that the parent
    // prepared.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::mkdir(path.as_ptr(), mode) } == 0 {
        return Ok(MountPoint::Made);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EEXIST) {
        return Ok(MountPoint::Found);
    }
    write_stderr_static(b"pent: cannot make a directory for a private mount\n");
    Err(err)
}

/// Set the mode of `path`. Async-signal-safe.
///
/// `mkdir(2)` and `open(2)` take the umask of the process away from the mode
/// of a new file, so a mount point that every program of the child must
/// reach needs this call too. The caller uses it only on a path that the
/// child made itself: the mode of a path of the host stays as it is.
///
/// # Errors
/// Returns the OS error of `chmod(2)`.
fn chmod_path(path: &CStr, mode: libc::mode_t) -> std::io::Result<()> {
    // SAFETY: chmod(2) with a NUL-terminated string that the parent
    // prepared.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::chmod(path.as_ptr(), mode) } == 0 {
        return Ok(());
    }
    Err(last_err(
        b"pent: cannot set the mode of a private mount point\n",
    ))
}

/// Make an empty file at `path`. A file that exists already is not an error.
/// Async-signal-safe.
///
/// # Errors
/// Returns the OS error of `open(2)`.
fn create_if_missing(path: &CStr) -> std::io::Result<MountPoint> {
    // SAFETY: open(2) with a NUL-terminated string that the parent
    // prepared. O_EXCL keeps an existing file as it is.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
            libc::c_int::from(0o600),
        )
    };
    if fd >= 0 {
        // SAFETY: `fd` is the descriptor that this function opened.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::close(fd) };
        return Ok(MountPoint::Made);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EEXIST) {
        return Ok(MountPoint::Found);
    }
    write_stderr_static(b"pent: cannot make a file for a private mount\n");
    Err(err)
}

impl PrivateBind {
    /// Open an `O_PATH` descriptor of the source. The child calls this
    /// before the tmpfs mounts hide the source. Async-signal-safe.
    pub(super) fn open_source(&self) {
        if matches!(
            self.kind,
            BindKind::EmptyDirectory(_) | BindKind::ParentsOnly
        ) {
            return;
        }
        // SAFETY: open(2) with a NUL-terminated string that the parent
        // prepared. O_PATH opens the inode only; it reads nothing.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let fd = unsafe { libc::open(self.source.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        self.source_fd.store(fd, Ordering::Relaxed);
    }

    /// Make the mount point and the mount. Async-signal-safe.
    ///
    /// # Errors
    /// Returns the OS error of the directory, the file or the mount.
    pub(super) fn apply(&self) -> std::io::Result<()> {
        for parent in &self.parents {
            let point = mkdir_if_missing(parent, 0o755)?;
            // The child sets the mode only on a directory that it made in
            // its own tmpfs. A directory of the host keeps its mode, and
            // the child often cannot change it anyway.
            if let (Some(mode), MountPoint::Made) = (self.forced_mode, point) {
                chmod_path(parent, mode.dir)?;
            }
        }
        let point = match self.kind {
            BindKind::ParentsOnly => return Ok(()),
            BindKind::EmptyDirectory(mode) => {
                mkdir_if_missing(&self.target, mode)?;
                return Ok(());
            }
            BindKind::Directory => mkdir_if_missing(&self.target, 0o755)?,
            BindKind::File => create_if_missing(&self.target)?,
        };
        if let (Some(mode), MountPoint::Made) = (self.forced_mode, point) {
            chmod_path(&self.target, mode.file)?;
        }
        let mut buf = [0u8; FD_PATH_LEN];
        let Some(source) = fd_path(self.source_fd.load(Ordering::Relaxed), &mut buf) else {
            write_stderr_static(b"pent: a private mount source is not open\n");
            return Err(std::io::Error::from_raw_os_error(libc::EBADF));
        };
        if self.access == BindAccess::ReadOnly {
            return bind_readonly(source, &self.target, 0);
        }
        // SAFETY: mount(2) with NUL-terminated strings. The source is the
        // descriptor that `open_source` opened.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe {
            libc::mount(
                source.as_ptr(),
                self.target.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND | libc::MS_REC,
                std::ptr::null(),
            )
        };
        if ret != 0 {
            return Err(last_err(b"pent: a private bind mount failed\n"));
        }
        Ok(())
    }
}
