//! The operations on the attributes of a node: `getattr`, `setattr`,
//! `readlink`, `statfs` and `access`.

use fuser::{AccessFlags, Errno, FileAttr, FileHandle, INodeNo, ReplyStatfs, TimeOrNow};
use std::fs::File;
use std::os::fd::{AsFd, AsRawFd};
use std::sync::Arc;

use super::sys::{attr_of, chmod_fd, last_errno, owned, proc_path, stat_fd, timespec_of};
use super::{Caller, Tree};

impl Tree {
    pub(super) fn getattr(&self, ino: INodeNo) -> Result<FileAttr, Errno> {
        let fd = self.fd(ino)?;
        let st = stat_fd(fd.as_fd())?;
        Ok(attr_of(u64::from(ino), &st))
    }

    #[allow(clippy::too_many_arguments)] // The arguments of the FUSE request.
    pub(super) fn setattr(
        &self,
        caller: Caller,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        fh: Option<FileHandle>,
    ) -> Result<FileAttr, Errno> {
        let fd = self.fd(ino)?;
        // Landlock controls only the truncation; the mode, the owner and
        // the times stay free, as with Landlock.
        if size.is_some() {
            self.require(
                caller,
                ino,
                None,
                crate::linux_landlock::access::TRUNCATE,
                pent_rules::FsOp::Write,
            )?;
        }
        if let Some(mode) = mode {
            chmod_fd(fd.as_fd(), mode)?;
        }
        if uid.is_some() || gid.is_some() {
            // `u32::MAX` is -1: no change.
            let (u, g) = (uid.unwrap_or(u32::MAX), gid.unwrap_or(u32::MAX));
            // SAFETY: the empty path is NUL-terminated.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let ret = unsafe {
                libc::fchownat(
                    fd.as_raw_fd(),
                    c"".as_ptr(),
                    u,
                    g,
                    libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if ret != 0 {
                return Err(last_errno());
            }
        }
        if let Some(size) = size {
            let open = fh.and_then(|fh| self.file(fh).ok());
            let file = match open {
                Some(file) => file,
                None => {
                    let path = proc_path(fd.as_fd());
                    // SAFETY: `path` is NUL-terminated.
                    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                    let new = owned(unsafe {
                        libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC)
                    })?;
                    Arc::new(File::from(new))
                }
            };
            file.set_len(size).map_err(Errno::from)?;
        }
        if atime.is_some() || mtime.is_some() {
            let times = [timespec_of(atime), timespec_of(mtime)];
            let path = proc_path(fd.as_fd());
            // SAFETY: `path` is NUL-terminated and `times` has two entries.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let ret = unsafe { libc::utimensat(libc::AT_FDCWD, path.as_ptr(), times.as_ptr(), 0) };
            if ret != 0 {
                return Err(last_errno());
            }
        }
        self.getattr(ino)
    }

    pub(super) fn readlink(&self, ino: INodeNo) -> Result<Vec<u8>, Errno> {
        let fd = self.fd(ino)?;
        let mut buf = vec![0u8; libc::PATH_MAX as usize];
        // SAFETY: the empty path is NUL-terminated, and `buf` has
        // `buf.len()` writable bytes.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let n = unsafe {
            libc::readlinkat(
                fd.as_raw_fd(),
                c"".as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        let n = usize::try_from(n).map_err(|_| last_errno())?;
        buf.truncate(n);
        Ok(buf)
    }

    pub(super) fn statfs(&self, ino: INodeNo, reply: ReplyStatfs) {
        let fd = match self.fd(ino) {
            Ok(fd) => fd,
            Err(e) => return reply.error(e),
        };
        // SAFETY: all zero bytes is a valid `statvfs`.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let mut st = unsafe { std::mem::zeroed::<libc::statvfs>() };
        // SAFETY: `st` is writable; `fstatvfs` accepts an `O_PATH`
        // descriptor.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { libc::fstatvfs(fd.as_raw_fd(), &raw mut st) } != 0 {
            return reply.error(last_errno());
        }
        let small = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
        reply.statfs(
            st.f_blocks,
            st.f_bfree,
            st.f_bavail,
            st.f_files,
            st.f_ffree,
            small(st.f_bsize),
            small(st.f_namemax),
            small(st.f_frsize),
        );
    }

    pub(super) fn access(&self, ino: INodeNo, mask: AccessFlags) -> Result<(), Errno> {
        let fd = self.fd(ino)?;
        // SAFETY: the empty path is NUL-terminated; the rest are integers.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe {
            libc::syscall(
                libc::SYS_faccessat2,
                fd.as_raw_fd(),
                c"".as_ptr(),
                mask.bits(),
                libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if ret != 0 {
            return Err(last_errno());
        }
        Ok(())
    }
}
