//! The operations on an open file: the handles, `open`, `create`,
//! `read`, `write` and the other calls on a handle.

use fuser::{Errno, FileAttr, FileHandle, INodeNo, OpenFlags};
use std::ffi::OsStr;
use std::fs::File;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::FileExt;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use super::policy::{file_kind_of, open_rights};
use super::sys::{chmod_fd, component, last_errno, lock, open_path, owned, proc_path};
use super::{Caller, Tree};

/// The open flags that the server removes before it opens the real file:
/// the kernel did the create, and the node is not a symbolic link.
const REOPEN_STRIP: libc::c_int = libc::O_CREAT | libc::O_EXCL | libc::O_NOCTTY | libc::O_NOFOLLOW;

impl Tree {
    pub(super) fn file(&self, fh: FileHandle) -> Result<Arc<File>, Errno> {
        lock(&self.files)
            .get(&u64::from(fh))
            .cloned()
            .ok_or(Errno::EBADF)
    }

    pub(super) fn new_fh(&self) -> u64 {
        self.next_fh.fetch_add(1, Ordering::Relaxed)
    }

    fn add_file(&self, file: File) -> FileHandle {
        self.add_shared(Arc::new(file))
    }

    fn add_shared(&self, file: Arc<File>) -> FileHandle {
        let fh = self.new_fh();
        lock(&self.files).insert(fh, file);
        FileHandle(fh)
    }

    pub(super) fn fallocate(
        &self,
        fh: FileHandle,
        offset: u64,
        length: u64,
        mode: i32,
    ) -> Result<(), Errno> {
        let file = self.file(fh)?;
        let offset = libc::off_t::try_from(offset).map_err(|_| Errno::EINVAL)?;
        let length = libc::off_t::try_from(length).map_err(|_| Errno::EINVAL)?;
        // SAFETY: fallocate(2) on an open file with integer arguments.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { libc::fallocate(file.as_raw_fd(), mode, offset, length) } != 0 {
            return Err(last_errno());
        }
        Ok(())
    }

    pub(super) fn lseek(&self, fh: FileHandle, offset: i64, whence: i32) -> Result<i64, Errno> {
        let file = self.file(fh)?;
        // SAFETY: lseek(2) on an open file with integer arguments. The
        // descriptor of the server has its own offset, so only `SEEK_DATA`
        // and `SEEK_HOLE` matter here.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let at = unsafe { libc::lseek(file.as_raw_fd(), offset, whence) };
        if at < 0 {
            return Err(last_errno());
        }
        Ok(at)
    }

    pub(super) fn open(
        &self,
        caller: Caller,
        ino: INodeNo,
        flags: OpenFlags,
    ) -> Result<FileHandle, Errno> {
        let needed = open_rights(flags.0);
        // The operation of an open: an open for a listing reads the
        // directory, so a list right is a read here (the reverse of
        // `FileKind::from(FsOp)` loses this on purpose).
        let op = match file_kind_of(needed) {
            pent_rules::FileKind::Exec => pent_rules::FsOp::Exec,
            pent_rules::FileKind::Write => pent_rules::FsOp::Write,
            pent_rules::FileKind::Read | pent_rules::FileKind::List => pent_rules::FsOp::Read,
        };
        // `open_is_static` checked an open that it keeps in the set.
        if !lock(&self.static_opens).contains(&(u64::from(ino), needed)) {
            self.require(caller, ino, None, needed, op)?;
        }
        let flags = (flags.0 & !REOPEN_STRIP) | libc::O_CLOEXEC;
        let key = (u64::from(ino), flags);
        if let Some(file) = lock(&self.shared)
            .get(&key)
            .and_then(std::sync::Weak::upgrade)
        {
            return Ok(self.add_shared(file));
        }
        let fd = self.fd(ino)?;
        let path = proc_path(fd.as_fd());
        // SAFETY: `path` is NUL-terminated.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let file = Arc::new(File::from(owned(unsafe {
            libc::open(path.as_ptr(), flags)
        })?));
        let mut shared = lock(&self.shared);
        // Forget the descriptors that no handle uses any more.
        shared.retain(|_, weak| weak.strong_count() > 0);
        shared.insert(key, Arc::downgrade(&file));
        drop(shared);
        Ok(self.add_shared(file))
    }

    /// Return true if an open of the node `ino` with `flags` needs no
    /// question: the grants give it, or the tree has no policy. Such an
    /// open runs at once in the reading thread.
    pub(super) fn open_is_static(&self, ino: INodeNo, flags: OpenFlags) -> bool {
        let Some(policy) = &self.policy else {
            return true;
        };
        let needed = open_rights(flags.0);
        let key = (u64::from(ino), needed);
        if lock(&self.static_opens).contains(&key) {
            return true;
        }
        let Ok(path) = self.path(ino) else {
            return false;
        };
        let given = !self.hidden(&path)
            && policy.grants.rights_in_area(&path, &policy.private_above) & needed == needed;
        if given {
            lock(&self.static_opens).insert(key);
        }
        given
    }

    pub(super) fn create(
        &self,
        caller: Caller,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
    ) -> Result<(FileAttr, FileHandle), Errno> {
        let path = self.path(parent)?.join(name);
        let had_stand_in = lock(&self.stand_ins).contains_key(&path);
        self.require(
            caller,
            parent,
            Some(name),
            crate::linux_landlock::access::MAKE_REG | open_rights(flags),
            pent_rules::FsOp::Create,
        )?;
        // A stand-in that this create made holds only for a file that the
        // create makes: a file of the host never takes the answer of another
        // name, and a failed create leaves no stand-in behind.
        let made_stand_in = !had_stand_in && lock(&self.stand_ins).contains_key(&path);
        let result = self.create_checked(caller, parent, name, mode, umask, flags, made_stand_in);
        if made_stand_in && !matches!(result, Ok((_, _, true))) {
            self.drop_stand_in(&path);
        }
        result.map(|(attr, fh, _)| (attr, fh))
    }

    /// The open of `create`, after its check. On `EEXIST` with no
    /// `O_EXCL` it opens the file of the host, after a check of that open
    /// as the open of an existing file when the check of the create used
    /// a stand-in (`made_stand_in`). Returns the attributes, the handle,
    /// and true when the call made the file.
    #[allow(clippy::too_many_arguments)] // the arguments of `create`, and one flag
    fn create_checked(
        &self,
        caller: Caller,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
        made_stand_in: bool,
    ) -> Result<(FileAttr, FileHandle, bool), Errno> {
        let cname = component(name)?;
        let dir = self.fd(parent)?;
        let mode = mode & !umask & 0o7777;
        let base = (flags & !(libc::O_CREAT | libc::O_EXCL | libc::O_NOCTTY))
            | libc::O_NOFOLLOW
            | libc::O_CLOEXEC;
        // SAFETY: `name` is NUL-terminated.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let made = owned(unsafe {
            libc::openat(
                dir.as_raw_fd(),
                cname.as_ptr(),
                base | libc::O_CREAT | libc::O_EXCL,
                mode,
            )
        });
        let (file, created) = match made {
            Ok(file) => (file, true),
            // A host process made the name after the lookup of the kernel.
            Err(e) if e == Errno::EEXIST && flags & libc::O_EXCL == 0 => {
                if made_stand_in {
                    // The file of the host gets its own answer, not the one
                    // of the sibling.
                    self.drop_stand_in(&self.path(parent)?.join(name));
                    self.require(
                        caller,
                        parent,
                        Some(name),
                        open_rights(flags),
                        pent_rules::FsOp::Write,
                    )?;
                }
                // SAFETY: `name` is NUL-terminated.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let file = owned(unsafe { libc::openat(dir.as_raw_fd(), cname.as_ptr(), base) })?;
                (file, false)
            }
            Err(e) => return Err(e),
        };
        if created {
            // The umask of pent also cut the mode; set the mode of the
            // request.
            chmod_fd(file.as_fd(), mode)?;
        }
        let node = open_path(dir.as_fd(), &cname)?;
        let attr = self.entry(node, parent, name)?;
        Ok((attr, self.add_file(File::from(file)), created))
    }

    pub(super) fn read(&self, fh: FileHandle, offset: u64, size: u32) -> Result<Vec<u8>, Errno> {
        #[cfg(test)]
        if let Some(seen) = &self.reads_seen {
            seen.fetch_add(1, Ordering::Relaxed);
        }
        let file = self.file(fh)?;
        let mut buf = vec![0u8; usize::try_from(size).unwrap_or(0)];
        let mut done = 0usize;
        while let Some(rest) = buf.get_mut(done..).filter(|r| !r.is_empty()) {
            let at = offset.saturating_add(u64::try_from(done).unwrap_or(u64::MAX));
            match file.read_at(rest, at) {
                Ok(0) => break,
                Ok(n) => done = done.saturating_add(n),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(Errno::from(e)),
            }
        }
        buf.truncate(done);
        Ok(buf)
    }

    pub(super) fn write(&self, fh: FileHandle, offset: u64, data: &[u8]) -> Result<u32, Errno> {
        let file = self.file(fh)?;
        file.write_all_at(data, offset).map_err(Errno::from)?;
        u32::try_from(data.len()).map_err(|_| Errno::EINVAL)
    }

    pub(super) fn release(&self, fh: FileHandle) {
        lock(&self.files).remove(&u64::from(fh));
    }

    pub(super) fn fsync(&self, fh: FileHandle, datasync: bool) -> Result<(), Errno> {
        let file = self.file(fh)?;
        let result = if datasync {
            file.sync_data()
        } else {
            file.sync_all()
        };
        result.map_err(Errno::from)
    }
}
