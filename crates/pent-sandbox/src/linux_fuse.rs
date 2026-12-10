//! The FUSE server of pent (design, section 5.5).
//!
//! The server gives a real directory of the host through a FUSE mount. The
//! child mounts `/dev/fuse` in the user namespace of the session
//! ([`mount_fuse`]) and sends the descriptor to the parent. The parent
//! serves it ([`serve`]) with the `fuser` crate.
//!
//! - **A node is an inode.** Each FUSE node holds an `O_PATH` descriptor of
//!   the real inode, and each operation uses the `*at` system calls on that
//!   descriptor. A rename on the host thus does not change the node. The
//!   real `(st_dev, st_ino)` pair names the node, so two names of one inode
//!   give one node.
//! - **One name, one component.** The kernel sends one component in each
//!   request. The server refuses a name with `/`, a NUL byte, `.` or `..`,
//!   and it opens each component with `O_NOFOLLOW`, so a request never
//!   leaves the tree through a symbolic link.
//! - **A pool of workers that grows.** Each request that can ask or wait
//!   (a lookup, an open, a create, a change of the tree) goes to an idle
//!   worker thread; when no worker is idle, the pool starts one more
//!   ([`Pool`]). An operation on a handle or a known node that never asks
//!   runs at once in one of the threads that read the requests.
//!   So a slow request, for example one that waits for a question, blocks
//!   no other request, and a request does not pay for the start of a
//!   thread. The answer to `INIT` has `FUSE_PARALLEL_DIROPS`, so the kernel
//!   also sends parallel requests in one directory.
//! - **The first `GETATTR` of the root.** The kernel makes the root inode
//!   with UID 0 and GID 0; the `user_id` option is only for the access
//!   check. In a user namespace that maps only the real user, UID 0 has no
//!   map, so the kernel refuses each write in the root until it reads the
//!   attributes of the root. The process that mounts thus does one `stat`
//!   of the mount root after the server runs.
//! - **The policy of an area.** In a sandbox, Landlock gives
//!   all rights on each FUSE root, and the server checks each access
//!   instead: it computes the Landlock rights that the grants give at the
//!   path ([`AreaPolicy`]), and it checks the right that Landlock would
//!   check for the operation. A new or a removed entry is checked at the
//!   path of the entry, where Landlock checks its directory: the rights at
//!   a path hold the rights of each parent, so the two differ only for a
//!   rule on the entry itself, and such a rule (`write ~/made/**`) means
//!   that the program may make the entry. An access with no right gets
//!   `EACCES`. A
//!   lookup, `getattr`, `readlink`, `access` and `statfs` need no right, as
//!   with Landlock. Each node keeps its parent and its name, so the server
//!   knows the path of the node, also after a rename.
//! - **The negative cache.** A lookup of a missing name gets a
//!   negative entry with a long validity time ([`NEGATIVE_TTL`]), so a
//!   repeated probe costs no request. The server watches the real
//!   directory with inotify, and when a process of the host makes the name,
//!   it tells the kernel to drop the entry (`FUSE_NOTIFY_INVAL_ENTRY`, or
//!   the expiry of `FUSE_HAS_EXPIRE_ONLY`, which keeps a mount below the
//!   entry). A directory that inotify cannot watch gets no negative entry.
//! - **The cache of a file.** An open in a watched directory
//!   keeps the page cache (`FOPEN_KEEP_CACHE`), so a second read makes no
//!   request. The watch also sees each change of a file there (a write, a
//!   new mode, a removal, a move away), and the server drops the cache of
//!   exactly that inode (`FUSE_NOTIFY_INVAL_INODE`) or that entry. A file
//!   in a directory with no watch is read again at each open. A lookup
//!   watches the directory, and an entry in a watched directory lives one
//!   hour ([`WATCHED_TTL`]), so a path that a program checks again costs no
//!   lookup. The attributes live 1 s ([`TTL`]): a write through a shared
//!   `mmap` makes no event, and the new `mtime` then drops the page cache
//!   (`FUSE_AUTO_INVAL_DATA`).
//! - **The inode number** that `stat` gives is the number of the node,
//!   because `fuser` uses the same number for both. A listing gives the
//!   number of the node when the node exists, else the real inode number.

mod attrs;
mod changes;
mod dirs;
mod files;
mod filesystem;
mod mount;
mod nodes;
mod policy;
mod pool;
mod session;
mod stand_in;
mod sys;
#[cfg(test)]
pub(crate) mod tests;
mod watch;

use fuser::FileType;
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::File;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;

use pool::Pool;

pub(crate) use mount::mount_fuse;
pub(crate) use policy::{AreaPolicy, FileContext};
pub(crate) use session::{serve, FuseServer};

/// The validity time of an entry and of its attributes in the kernel.
const TTL: Duration = Duration::from_secs(1);

/// The validity time of a negative entry. The watch of its directory
/// drops the entry when the name appears, so the time can be long.
const NEGATIVE_TTL: Duration = Duration::from_secs(3600);

/// The validity time of an entry in a watched directory: the watch drops
/// it at each change. The attributes keep [`TTL`]: a write
/// through a shared `mmap` makes no event, and a new `mtime` at the next
/// `GETATTR` drops the page cache (`FUSE_AUTO_INVAL_DATA`).
const WATCHED_TTL: Duration = Duration::from_secs(3600);

/// An error of the FUSE server.
#[derive(Debug, Error)]
pub(crate) enum FuseError {
    /// The root directory of the tree cannot be read.
    #[error("cannot read the root of the FUSE tree: {0}")]
    Root(#[source] std::io::Error),
    /// The `INIT` exchange with the kernel failed.
    #[error("the FUSE handshake failed: {0}")]
    Handshake(#[source] std::io::Error),
    /// The thread of the session did not start.
    #[error("cannot start the FUSE session thread: {0}")]
    Thread(#[source] std::io::Error),
    /// The session stopped with an error.
    #[cfg(test)]
    #[error("the FUSE session failed: {0}")]
    Session(#[source] std::io::Error),
    /// The session thread panicked.
    #[cfg(test)]
    #[error("the FUSE session thread panicked")]
    Panicked,
}

/// The process that made a request: its PID in the PID namespace of the
/// child, as the kernel gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Caller(u32);

/// The inotify watches of the directories that hold a negative entry.
struct Watches {
    fd: Arc<OwnedFd>,
    /// The watch of each directory, both ways.
    maps: Mutex<WatchMaps>,
    /// True when the thread that reads the events runs.
    running: std::sync::atomic::AtomicBool,
}

#[derive(Default)]
struct WatchMaps {
    by_wd: HashMap<i32, u64>,
    by_node: HashMap<u64, i32>,
}

/// One node: an `O_PATH` descriptor of a real inode.
struct Node {
    fd: Arc<OwnedFd>,
    key: InodeKey,
    /// The lookup count of the kernel. The node goes when it is 0.
    lookups: u64,
    /// The directory and the name of the last lookup, a create or a
    /// rename. The root has none.
    parent: u64,
    name: OsString,
}

/// The longest chain of parents that [`Tree::path`] follows.
const MAX_DEPTH: usize = 4096;

/// The real identity of an inode: `(st_dev, st_ino)`.
type InodeKey = (u64, u64);

/// The table of nodes.
struct Inodes {
    nodes: HashMap<u64, Node>,
    by_key: HashMap<InodeKey, u64>,
    /// The node of each entry (a directory node and a name), for the
    /// events of the watches.
    by_entry: HashMap<(u64, OsString), u64>,
    next: u64,
}

/// One entry of a directory listing.
struct DirItem {
    name: OsString,
    ino: u64,
    kind: FileType,
}

/// The state of the server. Each request thread holds an `Arc` of it.
struct Tree {
    inodes: Mutex<Inodes>,
    files: Mutex<HashMap<u64, Arc<File>>>,
    dirs: Mutex<HashMap<u64, Arc<Vec<DirItem>>>>,
    next_fh: AtomicU64,
    /// The policy of the area, or `None` to serve each access.
    policy: Option<AreaPolicy>,
    /// The temporary siblings that the program made in this run, with the
    /// path of the file whose answer each one gets.
    stand_ins: Mutex<HashMap<PathBuf, PathBuf>>,
    /// The open descriptor of each node and set of open flags, while a
    /// handle uses it: a second open with the same flags shares it, with
    /// no new open of the real file. `pread` and `pwrite` take an offset,
    /// so the handles do not share a position.
    shared: Mutex<HashMap<(u64, libc::c_int), std::sync::Weak<File>>>,
    /// The opens that the grants gave already: a node and the rights. The
    /// grants and the pent class do not change during a run, so a later
    /// open with the same rights needs no check. A rename clears the set,
    /// because it changes the paths of the nodes.
    static_opens: Mutex<std::collections::HashSet<(u64, u64)>>,
    /// The watches of the negative cache, or `None` without inotify.
    watches: Option<Watches>,
    /// The notifier of the session, to drop an entry.
    notifier: std::sync::OnceLock<fuser::Notifier>,
    /// A test hook: the number of lookups of each name.
    #[cfg(test)]
    lookups_seen: Option<Arc<Mutex<HashMap<OsString, u32>>>>,
    /// A test hook: the number of `READ` requests.
    #[cfg(test)]
    reads_seen: Option<Arc<AtomicU64>>,
    /// A test hook: a lookup of this name waits this long.
    #[cfg(test)]
    slow_lookup: Option<(OsString, Duration)>,
    /// A test hook: after the open of a lookup of this name, the host
    /// makes the file at this path.
    #[cfg(test)]
    make_after_open: Option<(OsString, PathBuf)>,
    /// A test hook: 1 drops each inotify event, 2 turns the next event
    /// into an overflow of the queue (see `Tree::overflow`).
    #[cfg(test)]
    lose_events: Option<Arc<std::sync::atomic::AtomicU8>>,
}

/// The `fuser` filesystem: it sends each request to the pool.
struct FuseTree {
    tree: Arc<Tree>,
    pool: Arc<Pool>,
}

impl Drop for FuseTree {
    /// The session ends: the workers end, and with them the last holds on
    /// the tree (its event sender too).
    fn drop(&mut self) {
        self.pool.close();
    }
}
