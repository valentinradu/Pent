//! The mount plan of the child: the mounts that it makes before Landlock
//! applies, in their order.

use super::binds::{OnFailure, PrivateBind, PrivateMount};
use super::machine_id::MachineIdMask;
use super::raw::{last_err, write_stderr_static};
use std::ffi::CString;
use std::path::Path;

/// The private mounts that the child makes before Landlock applies.
#[derive(Debug, Default)]
pub(super) struct MountPlan {
    /// Make the mount tree private (only in a new mount namespace).
    pub(super) make_private: bool,
    /// Mount a new `proc` on `/proc`. This needs a new PID namespace, and
    /// it then shows only the processes of the sandbox.
    pub(super) private_proc: bool,
    /// Empty tmpfs mounts over the directories of
    /// [`PRIVATE_DIRS`](super::private::PRIVATE_DIRS).
    pub(super) private_dirs: Vec<PrivateMount>,
    /// The mounts that restore what the session needs inside the private
    /// tmpfs mounts, and the `resolv.conf` of the proxy.
    pub(super) private_binds: Vec<PrivateBind>,
    /// Paths to bind-mount read-only onto themselves (`<workspace>/.pent`).
    pub(super) readonly: Vec<CString>,
    /// Directories to hide with an empty tmpfs. Only a directory that no
    /// private tmpfs already hides is in this list.
    pub(super) mask_dirs: Vec<CString>,
    /// Socket files to hide with a bind mount of `/dev/null`.
    pub(super) mask_files: Vec<CString>,
    /// The random identifier over `/etc/machine-id`.
    pub(super) machine_id: Option<MachineIdMask>,
    /// Directories to hide with an empty, read-only tmpfs: the config and
    /// the state directory of pent. A write there fails with EROFS.
    pub(super) guard_dirs: Vec<CString>,
}

pub(super) fn to_cstring(path: &Path) -> Option<CString> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(path.as_os_str().as_bytes()).ok()
}

impl MountPlan {
    /// Open an `O_PATH` descriptor of each private bind source, before the
    /// tmpfs mounts hide them. Async-signal-safe.
    fn open_private_sources(&self) {
        for bind in &self.private_binds {
            bind.open_source();
        }
    }

    /// Cover each private directory with an empty tmpfs, then make the
    /// mounts that restore what the session needs. Async-signal-safe.
    ///
    /// # Errors
    /// A failure of a tmpfs mount is fatal, and so is a failure of a bind
    /// with [`OnFailure::Stop`].
    fn apply_private_dirs(&self) -> std::io::Result<()> {
        for mount in &self.private_dirs {
            // SAFETY: mount(2) with NUL-terminated strings that the parent
            // prepared.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let ret = unsafe {
                libc::mount(
                    c"tmpfs".as_ptr(),
                    mount.target.as_ptr(),
                    c"tmpfs".as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV,
                    mount.data.as_ptr().cast(),
                )
            };
            if ret != 0 {
                return Err(last_err(
                    b"pent: cannot make a private temporary directory\n",
                ));
            }
        }
        for bind in &self.private_binds {
            if let Err(err) = bind.apply() {
                match bind.on_failure {
                    OnFailure::Stop => return Err(err),
                    OnFailure::Warn => {
                        write_stderr_static(b"pent: an optional private mount failed\n");
                    }
                }
            }
        }
        Ok(())
    }

    /// Make the private mounts. Async-signal-safe.
    ///
    /// # Errors
    /// A failure to make the tree private, to make a path read-only or to
    /// hide a path is fatal. A failure of the `resolv.conf` mount is only
    /// reported.
    pub(super) fn apply(&self) -> std::io::Result<()> {
        if !self.make_private {
            return Ok(());
        }
        // The sources must be open before a tmpfs hides them.
        self.open_private_sources();
        // After unshare(CLONE_NEWNS) in a user namespace, inherited mounts
        // are slaves. Make the tree private before new mounts, so that no
        // mount propagates to the host.
        // SAFETY: mount(2) with static NUL-terminated strings.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe {
            libc::mount(
                c"none".as_ptr(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            )
        };
        if ret != 0 {
            return Err(last_err(b"pent: mount --make-rprivate / failed\n"));
        }

        if self.private_proc {
            // A new `proc` shows only the processes of the PID namespace of
            // the process that mounts it. The mount comes before the
            // private directories: their bind mounts go through
            // `/proc/self/fd`.
            // SAFETY: mount(2) with static NUL-terminated strings.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let ret = unsafe {
                libc::mount(
                    c"proc".as_ptr(),
                    c"/proc".as_ptr(),
                    c"proc".as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    std::ptr::null(),
                )
            };
            if ret != 0 {
                return Err(last_err(b"pent: cannot mount a private /proc\n"));
            }
        }

        // The private temporary and runtime directories, and the mounts
        // that restore what the session needs in them (the `resolv.conf` of
        // the proxy among them).
        self.apply_private_dirs()?;

        for path in &self.readonly {
            bind_readonly(path, path, libc::MS_REC)?;
        }

        for dir in &self.mask_dirs {
            // SAFETY: mount(2) with NUL-terminated strings.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let ret = unsafe {
                libc::mount(
                    c"tmpfs".as_ptr(),
                    dir.as_ptr(),
                    c"tmpfs".as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    c"size=16k,mode=0700".as_ptr().cast(),
                )
            };
            if ret != 0 {
                return Err(last_err(b"pent: cannot hide a directory with a tmpfs\n"));
            }
        }

        for file in &self.mask_files {
            // SAFETY: mount(2) with NUL-terminated strings.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let ret = unsafe {
                libc::mount(
                    c"/dev/null".as_ptr(),
                    file.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                )
            };
            if ret != 0 {
                return Err(last_err(b"pent: cannot hide a container socket\n"));
            }
        }

        if let Some(mask) = &self.machine_id {
            mask.apply()?;
        }

        // The directories of pent. The read-only bind mounts above come
        // first, so a mask can be on a path below a read-only directory.
        for dir in &self.guard_dirs {
            // SAFETY: mount(2) with NUL-terminated strings.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let ret = unsafe {
                libc::mount(
                    c"tmpfs".as_ptr(),
                    dir.as_ptr(),
                    c"tmpfs".as_ptr(),
                    libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    c"size=4k,mode=0700".as_ptr().cast(),
                )
            };
            if ret != 0 {
                return Err(last_err(b"pent: cannot hide a directory of pent\n"));
            }
        }
        Ok(())
    }
}

/// Bind-mount `src` on `dst` and make the new mount read-only. `extra` adds
/// flags to the bind (for example `MS_REC`). Async-signal-safe.
///
/// # Errors
/// Returns the OS error of the mount or of the remount.
pub(super) fn bind_readonly(
    src: &std::ffi::CStr,
    dst: &std::ffi::CStr,
    extra: libc::c_ulong,
) -> std::io::Result<()> {
    // SAFETY: mount(2) with NUL-terminated strings that the parent prepared.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ret = unsafe {
        libc::mount(
            src.as_ptr(),
            dst.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | extra,
            std::ptr::null(),
        )
    };
    if ret != 0 {
        return Err(last_err(b"pent: a read-only bind mount failed\n"));
    }
    let locked =
        locked_mount_flags(dst).map_err(|_| last_err(b"pent: statfs of a bind mount failed\n"))?;
    // SAFETY: as above.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ret = unsafe {
        libc::mount(
            std::ptr::null(),
            dst.as_ptr(),
            std::ptr::null(),
            libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY | locked,
            std::ptr::null(),
        )
    };
    if ret != 0 {
        return Err(last_err(b"pent: a read-only remount failed\n"));
    }
    Ok(())
}

/// Mount flags that a bind mount inherits and must keep on a remount.
///
/// A remount that drops a flag of a mount from a less privileged mount
/// namespace fails with EPERM. Async-signal-safe.
fn locked_mount_flags(path: &std::ffi::CStr) -> std::io::Result<libc::c_ulong> {
    let mut st = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `path` is NUL-terminated and `st` is writable. glibc
    // implements statvfs with the statfs system call and the ST_* flags
    // that the kernel returns; it does not allocate.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::statvfs(path.as_ptr(), st.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: statvfs succeeded, so the struct is initialized.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let st = unsafe { st.assume_init() };
    let f = st.f_flag;
    // The `ST_*` values come from the kernel, so they are the same for
    // each C library. `libc` does not give `ST_RELATIME` a name for musl,
    // thus pent writes the values itself and no target is left out.
    const ST_NOSUID: libc::c_ulong = 2;
    const ST_NODEV: libc::c_ulong = 4;
    const ST_NOEXEC: libc::c_ulong = 8;
    const ST_NOATIME: libc::c_ulong = 1024;
    const ST_NODIRATIME: libc::c_ulong = 2048;
    const ST_RELATIME: libc::c_ulong = 4096;
    let pairs: [(libc::c_ulong, libc::c_ulong); 6] = [
        (ST_NOSUID, libc::MS_NOSUID),
        (ST_NODEV, libc::MS_NODEV),
        (ST_NOEXEC, libc::MS_NOEXEC),
        (ST_NOATIME, libc::MS_NOATIME),
        (ST_NODIRATIME, libc::MS_NODIRATIME),
        (ST_RELATIME, libc::MS_RELATIME),
    ];
    Ok(pairs
        .iter()
        .filter(|(st_flag, _)| f & st_flag != 0)
        .fold(0, |acc, (_, ms)| acc | ms))
}
