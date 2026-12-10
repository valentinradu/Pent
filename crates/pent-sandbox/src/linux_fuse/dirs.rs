//! The lookup of a name and the listing of a directory.

use fuser::{Errno, FileAttr, FileHandle, FileType, INodeNo, ReplyDirectory};
use std::ffi::OsStr;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirEntryExt;
use std::sync::Arc;
use std::time::Duration;

use super::sys::{component, lock, open_path, proc_path, stat_fd};
use super::{Caller, DirItem, Tree, TTL, WATCHED_TTL};

/// The answer of a lookup.
pub(super) enum Lookup {
    /// The name exists; the entry lives this long.
    Found(FileAttr, Duration),
    /// The name is missing, and a watch of its directory holds: the kernel
    /// may keep a negative entry.
    Missing,
}

impl Tree {
    /// Open `name` in `parent`, remember the node, and give its attributes.
    pub(super) fn lookup(&self, parent: INodeNo, name: &OsStr) -> Result<Lookup, Errno> {
        #[cfg(test)]
        if let Some((slow, wait)) = &self.slow_lookup {
            if slow == name {
                std::thread::sleep(*wait);
            }
        }
        #[cfg(test)]
        if let Some(seen) = &self.lookups_seen {
            *lock(seen).entry(name.to_owned()).or_default() += 1;
        }
        let cname = component(name)?;
        if self.policy.is_some() && self.hidden(&self.path(parent)?.join(name)) {
            return Err(Errno::ENOENT);
        }
        let dir = self.fd(parent)?;
        // The watch comes first: a name that appears or goes after the open
        // then gives an event, and the long entry never stays stale.
        let watched = self.watch(parent, &dir);
        let opened = open_path(dir.as_fd(), &cname);
        #[cfg(test)]
        if let Some((made, path)) = &self.make_after_open {
            if made == name {
                // The test checks the result through the mount.
                let _ = std::fs::write(path, "");
            }
        }
        match opened {
            Ok(fd) => {
                let ttl = if watched { WATCHED_TTL } else { TTL };
                self.entry(fd, parent, name)
                    .map(|attr| Lookup::Found(attr, ttl))
            }
            Err(e) if e == Errno::ENOENT && watched => Ok(Lookup::Missing),
            Err(e) => Err(e),
        }
    }

    /// Read the whole directory at `opendir`, so that the offsets of
    /// `readdir` stay valid while the directory changes.
    pub(super) fn opendir(&self, caller: Caller, ino: INodeNo) -> Result<FileHandle, Errno> {
        self.require(
            caller,
            ino,
            None,
            crate::linux_landlock::access::READ_DIR,
            pent_rules::FsOp::List,
        )?;
        // The names of the pent class are not in a listing.
        let dir_path = if self.policy.is_some() {
            Some(self.path(ino)?)
        } else {
            None
        };
        let fd = self.fd(ino)?;
        let path = proc_path(fd.as_fd());
        let path = std::path::Path::new(OsStr::from_bytes(path.as_bytes()));
        let mut items = vec![
            DirItem {
                name: ".".into(),
                ino: u64::from(ino),
                kind: FileType::Directory,
            },
            DirItem {
                name: "..".into(),
                ino: u64::from(INodeNo::ROOT),
                kind: FileType::Directory,
            },
        ];
        let dev = stat_fd(fd.as_fd())?.st_dev;
        for entry in std::fs::read_dir(path).map_err(Errno::from)? {
            let entry = entry.map_err(Errno::from)?;
            let kind = entry
                .file_type()
                .ok()
                .and_then(FileType::from_std)
                .unwrap_or(FileType::RegularFile);
            if dir_path
                .as_ref()
                .is_some_and(|d| self.hidden(&d.join(entry.file_name())))
            {
                continue;
            }
            let real = entry.ino();
            // A mount point below has another device; the real number is
            // then only a hint.
            let known = lock(&self.inodes).by_key.get(&(dev, real)).copied();
            items.push(DirItem {
                name: entry.file_name(),
                ino: known.unwrap_or(real),
                kind,
            });
        }
        let fh = self.new_fh();
        lock(&self.dirs).insert(fh, Arc::new(items));
        Ok(FileHandle(fh))
    }

    pub(super) fn readdir(&self, fh: FileHandle, offset: u64, mut reply: ReplyDirectory) {
        let Some(items) = lock(&self.dirs).get(&u64::from(fh)).cloned() else {
            reply.error(Errno::EBADF);
            return;
        };
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        for (i, item) in items.iter().enumerate().skip(start) {
            let next = u64::try_from(i).unwrap_or(u64::MAX).saturating_add(1);
            if reply.add(INodeNo(item.ino), next, item.kind, &item.name) {
                break;
            }
        }
        reply.ok();
    }

    pub(super) fn releasedir(&self, fh: FileHandle) {
        lock(&self.dirs).remove(&u64::from(fh));
    }
}
