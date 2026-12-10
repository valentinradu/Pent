//! The operations that change the tree: `mkdir`, `symlink`, `mknod`,
//! `unlink`, `rmdir` and `rename`.

use fuser::{Errno, FileAttr, INodeNo, RenameFlags};
use std::ffi::{CString, OsStr};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use super::policy::entry_rights;
use super::sys::{chmod_fd, component, key_of, last_errno, lock, open_path, stat_fd};
use super::{Caller, Tree};

impl Tree {
    pub(super) fn mkdir(
        &self,
        caller: Caller,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
    ) -> Result<FileAttr, Errno> {
        self.require(
            caller,
            parent,
            Some(name),
            crate::linux_landlock::access::MAKE_DIR,
            pent_rules::FsOp::Create,
        )?;
        let cname = component(name)?;
        let dir = self.fd(parent)?;
        let mode = mode & !umask & 0o7777;
        // SAFETY: `cname` is NUL-terminated.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { libc::mkdirat(dir.as_raw_fd(), cname.as_ptr(), mode) } != 0 {
            return Err(last_errno());
        }
        let fd = open_path(dir.as_fd(), &cname)?;
        // The umask of pent also cut the mode; set the mode of the request.
        chmod_fd(fd.as_fd(), mode)?;
        self.entry(fd, parent, name)
    }

    pub(super) fn symlink(
        &self,
        caller: Caller,
        parent: INodeNo,
        name: &OsStr,
        target: &Path,
    ) -> Result<FileAttr, Errno> {
        self.require(
            caller,
            parent,
            Some(name),
            crate::linux_landlock::access::MAKE_SYM,
            pent_rules::FsOp::Create,
        )?;
        let cname = component(name)?;
        let ctarget = CString::new(target.as_os_str().as_bytes()).map_err(|_| Errno::EINVAL)?;
        let dir = self.fd(parent)?;
        // SAFETY: both strings are NUL-terminated.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { libc::symlinkat(ctarget.as_ptr(), dir.as_raw_fd(), cname.as_ptr()) } != 0 {
            return Err(last_errno());
        }
        let fd = open_path(dir.as_fd(), &cname)?;
        self.entry(fd, parent, name)
    }

    /// Make a named pipe, a Unix socket or an empty regular file. A device
    /// node gets `EPERM`.
    pub(super) fn mknod(
        &self,
        caller: Caller,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
    ) -> Result<FileAttr, Errno> {
        use crate::linux_landlock::access;
        let needed = match mode & libc::S_IFMT {
            libc::S_IFIFO => access::MAKE_FIFO,
            libc::S_IFSOCK => access::MAKE_SOCK,
            libc::S_IFREG | 0 => access::MAKE_REG,
            _ => return Err(Errno::EPERM),
        };
        self.require(caller, parent, Some(name), needed, pent_rules::FsOp::Create)?;
        let cname = component(name)?;
        let dir = self.fd(parent)?;
        let perm = mode & !umask & 0o7777;
        // SAFETY: `cname` is NUL-terminated; the rest are integers.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe {
            libc::mknodat(
                dir.as_raw_fd(),
                cname.as_ptr(),
                (mode & libc::S_IFMT) | perm,
                0,
            )
        };
        if ret != 0 {
            return Err(last_errno());
        }
        let fd = open_path(dir.as_fd(), &cname)?;
        // The umask of pent also cut the mode; set the mode of the request.
        chmod_fd(fd.as_fd(), perm)?;
        self.entry(fd, parent, name)
    }

    pub(super) fn unlink(
        &self,
        caller: Caller,
        parent: INodeNo,
        name: &OsStr,
        flags: libc::c_int,
    ) -> Result<(), Errno> {
        let needed = if flags & libc::AT_REMOVEDIR != 0 {
            crate::linux_landlock::access::REMOVE_DIR
        } else {
            crate::linux_landlock::access::REMOVE_FILE
        };
        self.require(caller, parent, Some(name), needed, pent_rules::FsOp::Delete)?;
        let cname = component(name)?;
        let dir = self.fd(parent)?;
        // SAFETY: `cname` is NUL-terminated.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { libc::unlinkat(dir.as_raw_fd(), cname.as_ptr(), flags) } != 0 {
            return Err(last_errno());
        }
        if self.policy.is_some() {
            if let Ok(dir_path) = self.path(parent) {
                self.drop_stand_in(&dir_path.join(name));
            }
        }
        Ok(())
    }

    pub(super) fn rename(
        &self,
        caller: Caller,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: RenameFlags,
    ) -> Result<(), Errno> {
        let (cname, cnewname) = (component(name)?, component(newname)?);
        let (from, to) = (self.fd(parent)?, self.fd(newparent)?);
        let source = stat_fd(open_path(from.as_fd(), &cname)?.as_fd())?;
        let exchange = flags.contains(RenameFlags::RENAME_EXCHANGE);
        let target = if exchange {
            Some(stat_fd(open_path(to.as_fd(), &cnewname)?.as_fd())?)
        } else {
            None
        };
        // The answer of the moved file, and the stand-in of the destination
        // before this call (see `move_stand_ins`).
        let mut paths = None;
        if self.policy.is_some() {
            use crate::linux_landlock::access;
            let (from_path, to_path) = (
                self.path(parent)?.join(name),
                self.path(newparent)?.join(newname),
            );
            let stand_ins = lock(&self.stand_ins);
            let answer = stand_ins
                .get(&from_path)
                .cloned()
                .unwrap_or_else(|| from_path.clone());
            let before = stand_ins.get(&to_path).cloned();
            drop(stand_ins);
            // A directory that moves into or out of a place where a rule of
            // the guard list matches file names at any depth would carry
            // such a name with no check of it (SEC-4). `EXDEV` makes a tool
            // copy each file, and each one asks as itself. A move in the
            // same name area keeps each name under the same rules.
            let is_dir = |st: &libc::stat| st.st_mode & libc::S_IFMT == libc::S_IFDIR;
            let moves_dir = is_dir(&source) || target.as_ref().is_some_and(is_dir);
            // Without a decider the static grants decide alone, as Landlock
            // does, and Landlock knows no class.
            let carries = self
                .policy
                .as_ref()
                .and_then(|policy| policy.shared.decider.as_ref())
                .is_some_and(|d| d.moves_guard(&from_path, &to_path));
            if moves_dir && carries {
                return Err(Errno::EXDEV);
            }
            paths = Some((from_path, to_path, answer, before));
            let (make, remove) = entry_rights(source.st_mode);
            let (mut on_from, mut on_to) = (remove, make);
            if let Some(target) = &target {
                let (make_back, remove_back) = entry_rights(target.st_mode);
                on_from |= make_back;
                on_to |= remove_back;
            }
            // Landlock needs `REFER` for a move to another directory.
            if parent != newparent {
                on_from |= access::REFER;
                on_to |= access::REFER;
            }
            self.require(
                caller,
                parent,
                Some(name),
                on_from,
                pent_rules::FsOp::Delete,
            )?;
            self.require(
                caller,
                newparent,
                Some(newname),
                on_to,
                pent_rules::FsOp::Create,
            )?;
        }
        // The system call directly: musl 1.2.5, the libc of the static
        // release, has no `renameat2` function.
        // SAFETY: both names are NUL-terminated; the descriptors and the
        // flags are integers, as the system call takes them.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                from.as_raw_fd(),
                cname.as_ptr(),
                to.as_raw_fd(),
                cnewname.as_ptr(),
                flags.bits(),
            )
        };
        let moved = if ret == 0 { Ok(()) } else { Err(last_errno()) };
        if let Some((from_path, to_path, answer, before)) = paths {
            self.move_stand_ins(
                &from_path,
                &to_path,
                &answer,
                before,
                moved.is_ok(),
                exchange,
            );
        }
        moved?;
        // The paths below the moved node change.
        lock(&self.static_opens).clear();
        self.moved(key_of(&source), newparent, newname);
        if let Some(target) = &target {
            self.moved(key_of(target), parent, name);
        }
        Ok(())
    }
}
