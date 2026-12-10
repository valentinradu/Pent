//! The inotify watches of the directories: the negative cache, the cache
//! of a file and the validity time of an entry.

use fuser::{FopenFlags, INodeNo};
use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::sys::{lock, owned, proc_path};
use super::{Tree, WatchMaps, Watches, TTL, WATCHED_TTL};

/// The events of a watched directory that make a name appear.
const APPEAR: u32 = libc::IN_CREATE | libc::IN_MOVED_TO;

/// The events of a watched directory that make a name go.
const GONE: u32 = libc::IN_DELETE | libc::IN_MOVED_FROM;

/// The events of a watched directory that change a file or the directory.
const CHANGE: u32 = libc::IN_MODIFY | libc::IN_ATTRIB | libc::IN_CLOSE_WRITE;

impl Watches {
    pub(super) fn new() -> Option<Self> {
        // SAFETY: inotify_init1(2) with integer flags.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let fd =
            owned(unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) }).ok()?;
        Some(Self {
            fd: Arc::new(fd),
            maps: Mutex::new(WatchMaps::default()),
            running: std::sync::atomic::AtomicBool::new(false),
        })
    }
}

/// Read the events of `fd` until the tree goes, and drop the entry of each
/// name that appears in a watched directory.
pub(super) fn watch_loop(fd: &OwnedFd, tree: &std::sync::Weak<Tree>) {
    let mut buf = [0u8; 4096];
    loop {
        let mut poll = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid `pollfd`; the timeout lets the loop see the end
        // of the tree.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ready = unsafe { libc::poll(&raw mut poll, 1, 500) };
        let Some(tree) = tree.upgrade() else {
            return;
        };
        if ready <= 0 {
            continue;
        }
        // SAFETY: `buf` has `buf.len()` writable bytes.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        let Ok(n) = usize::try_from(n) else {
            continue;
        };
        tree.events(buf.get(..n).unwrap_or_default());
    }
}

/// Tell the kernel to drop the entry `name` in the directory node `dir`.
/// The expiry keeps a mount below the entry; an old kernel has only the
/// invalidation.
fn drop_entry(notifier: &fuser::Notifier, dir: u64, name: &OsStr) {
    if notifier.expire_entry(INodeNo(dir), name).is_err() {
        // The kernel may know no entry for the name; the error then means
        // nothing.
        let _ = notifier.inval_entry(INodeNo(dir), name);
    }
}

impl Tree {
    /// Watch the directory `dir` (the node `ino`) for new names. Returns
    /// true when a watch holds it, so a negative entry there is safe.
    pub(super) fn watch(&self, ino: INodeNo, dir: &OwnedFd) -> bool {
        let Some(watches) = &self.watches else {
            return false;
        };
        if !watches.running.load(Ordering::Acquire) {
            return false;
        }
        let id = u64::from(ino);
        let mut maps = lock(&watches.maps);
        if maps.by_node.contains_key(&id) {
            return true;
        }
        let path = proc_path(dir.as_fd());
        // SAFETY: `path` is NUL-terminated; the rest are integers.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let wd = unsafe {
            libc::inotify_add_watch(
                watches.fd.as_raw_fd(),
                path.as_ptr(),
                APPEAR | GONE | CHANGE | libc::IN_ONLYDIR,
            )
        };
        if wd < 0 {
            // At the limit of watches the tree just gives no negative
            // entry.
            return false;
        }
        maps.by_wd.insert(wd, id);
        maps.by_node.insert(id, wd);
        true
    }

    /// Handle a buffer of inotify events: drop the entry of each name that
    /// appears, and forget a watch that the kernel removed.
    pub(super) fn events(&self, mut buf: &[u8]) {
        const HEADER: usize = std::mem::size_of::<libc::inotify_event>();
        let word = |b: &[u8], at: usize| {
            b.get(at..at.saturating_add(4))
                .and_then(|w| <[u8; 4]>::try_from(w).ok())
                .map(u32::from_ne_bytes)
        };
        while buf.len() >= HEADER {
            let (Some(wd), Some(mask), Some(len)) = (word(buf, 0), word(buf, 4), word(buf, 12))
            else {
                return;
            };
            let len = usize::try_from(len).unwrap_or(usize::MAX);
            let Some(name) = buf.get(HEADER..HEADER.saturating_add(len)) else {
                return;
            };
            // The name is padded with NUL bytes.
            let name = name.split(|b| *b == 0).next().unwrap_or_default();
            let wd = i32::from_ne_bytes(wd.to_ne_bytes());
            self.event(wd, mask, OsStr::from_bytes(name));
            buf = buf.get(HEADER.saturating_add(len)..).unwrap_or_default();
        }
    }

    fn event(&self, wd: i32, mask: u32, name: &OsStr) {
        let Some(watches) = &self.watches else {
            return;
        };
        #[cfg(test)]
        if let Some(lose) = &self.lose_events {
            match lose.load(Ordering::Acquire) {
                1 => return,
                2 => {
                    lose.store(0, Ordering::Release);
                    self.overflow();
                    return;
                }
                _ => {}
            }
        }
        if mask & libc::IN_Q_OVERFLOW != 0 {
            self.overflow();
            return;
        }
        let node = {
            let mut maps = lock(&watches.maps);
            if mask & libc::IN_IGNORED != 0 {
                if let Some(node) = maps.by_wd.remove(&wd) {
                    maps.by_node.remove(&node);
                }
                return;
            }
            maps.by_wd.get(&wd).copied()
        };
        let (Some(dir), Some(notifier)) = (node, self.notifier.get()) else {
            return;
        };
        if name.is_empty() {
            // An event of the directory itself.
            if mask & CHANGE != 0 {
                // The kernel may have no cache of the directory; the error
                // then means nothing.
                let _ = notifier.inval_inode(INodeNo(dir), 0, 0);
            }
            return;
        }
        if mask & (APPEAR | GONE) != 0 {
            drop_entry(notifier, dir, name);
            // The directory changed too (its times, its links, its list).
            // The kernel may have no cache of it; the error then means
            // nothing.
            let _ = notifier.inval_inode(INodeNo(dir), 0, 0);
        }
        if mask & (CHANGE | GONE) != 0 {
            let file = lock(&self.inodes)
                .by_entry
                .get(&(dir, name.to_owned()))
                .copied();
            if let Some(file) = file {
                // The attributes and each page of the file. The kernel may
                // have no cache of the file; the error then means nothing.
                let _ = notifier.inval_inode(INodeNo(file), 0, 0);
            }
        }
    }

    /// The queue of inotify overflowed, so the server lost events: drop
    /// each entry, each attribute and each page cache that a lost event
    /// could make stale. A negative entry has no record in the server, so
    /// each name that now exists in a watched directory drops its entry.
    pub(super) fn overflow(&self) {
        let (Some(watches), Some(notifier)) = (&self.watches, self.notifier.get()) else {
            return;
        };
        tracing::debug!("the inotify queue overflowed: the FUSE caches drop");
        let entries: Vec<((u64, OsString), u64)> = lock(&self.inodes)
            .by_entry
            .iter()
            .map(|(entry, file)| (entry.clone(), *file))
            .collect();
        // The kernel may know no entry and no cache for a node; an error of
        // a notification then means nothing.
        for ((dir, name), file) in &entries {
            drop_entry(notifier, *dir, name);
            // No cache of the node: the error means nothing.
            let _ = notifier.inval_inode(INodeNo(*file), 0, 0);
        }
        let dirs: Vec<u64> = lock(&watches.maps).by_node.keys().copied().collect();
        for dir in dirs {
            // No cache of the directory: the error means nothing.
            let _ = notifier.inval_inode(INodeNo(dir), 0, 0);
            let Ok(fd) = self.fd(INodeNo(dir)) else {
                continue;
            };
            let path = proc_path(fd.as_fd());
            let Ok(list) = std::fs::read_dir(Path::new(OsStr::from_bytes(path.as_bytes()))) else {
                continue;
            };
            for entry in list.flatten() {
                drop_entry(notifier, dir, &entry.file_name());
            }
        }
    }

    /// The validity time of the entry of the node `ino`: long when a watch
    /// of its directory holds. Its attributes always keep [`TTL`].
    pub(super) fn ttl_of(&self, ino: INodeNo) -> Duration {
        let parent = lock(&self.inodes)
            .nodes
            .get(&u64::from(ino))
            .map(|n| n.parent);
        let watched = match (parent, &self.watches) {
            (Some(parent), Some(watches)) => lock(&watches.maps).by_node.contains_key(&parent),
            _ => false,
        };
        if watched {
            WATCHED_TTL
        } else {
            TTL
        }
    }

    /// The flags of an open of the node `ino`: keep the page cache when a
    /// watch of its directory holds, so that a change is seen at once.
    pub(super) fn open_flags(&self, ino: INodeNo) -> FopenFlags {
        let parent = lock(&self.inodes)
            .nodes
            .get(&u64::from(ino))
            .map(|n| n.parent);
        let watched = parent.is_some_and(|p| {
            self.fd(INodeNo(p))
                .is_ok_and(|dir| self.watch(INodeNo(p), &dir))
        });
        if watched {
            FopenFlags::FOPEN_KEEP_CACHE
        } else {
            FopenFlags::empty()
        }
    }

    /// Remove the watch of the node `id`, which the kernel forgot.
    pub(super) fn unwatch(&self, id: u64) {
        let Some(watches) = &self.watches else {
            return;
        };
        let mut maps = lock(&watches.maps);
        if let Some(wd) = maps.by_node.remove(&id) {
            maps.by_wd.remove(&wd);
            // SAFETY: inotify_rm_watch(2) with integers.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::inotify_rm_watch(watches.fd.as_raw_fd(), wd) };
        }
    }
}
