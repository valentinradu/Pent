//! The table of nodes: each node holds an `O_PATH` descriptor of a real
//! inode, its lookup count, and its parent and name for its path.

use fuser::{Errno, FileAttr, INodeNo};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd, OwnedFd};
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use super::policy::AreaPolicy;
use super::sys::{attr_of, key_of, lock, stat_fd};
use super::{InodeKey, Inodes, Node, Tree, Watches, MAX_DEPTH};

impl Inodes {
    /// Give the node `id` the entry `name` of `parent`, and keep the index.
    fn set_entry(&mut self, id: u64, parent: u64, name: &OsStr) {
        let Some(node) = self.nodes.get_mut(&id) else {
            return;
        };
        let old = (
            node.parent,
            std::mem::replace(&mut node.name, name.to_owned()),
        );
        node.parent = parent;
        if self.by_entry.get(&old) == Some(&id) {
            self.by_entry.remove(&old);
        }
        self.by_entry.insert((parent, name.to_owned()), id);
    }
}

impl Tree {
    pub(super) fn new(root: OwnedFd, policy: Option<AreaPolicy>) -> std::io::Result<Self> {
        let st = stat_fd(root.as_fd()).map_err(|e| std::io::Error::from_raw_os_error(e.code()))?;
        if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
        }
        let key = key_of(&st);
        let root_id = u64::from(INodeNo::ROOT);
        let mut nodes = HashMap::new();
        nodes.insert(
            root_id,
            Node {
                fd: Arc::new(root),
                key,
                lookups: 1,
                parent: 0,
                name: OsString::new(),
            },
        );
        let mut by_key = HashMap::new();
        by_key.insert(key, root_id);
        Ok(Self {
            inodes: Mutex::new(Inodes {
                by_entry: HashMap::new(),
                nodes,
                by_key,
                next: root_id.saturating_add(1),
            }),
            files: Mutex::new(HashMap::new()),
            dirs: Mutex::new(HashMap::new()),
            next_fh: AtomicU64::new(1),
            policy,
            stand_ins: Mutex::new(HashMap::new()),
            shared: Mutex::new(HashMap::new()),
            static_opens: Mutex::new(std::collections::HashSet::new()),
            watches: Watches::new(),
            notifier: std::sync::OnceLock::new(),
            #[cfg(test)]
            lookups_seen: None,
            #[cfg(test)]
            reads_seen: None,
            #[cfg(test)]
            slow_lookup: None,
            #[cfg(test)]
            make_after_open: None,
            #[cfg(test)]
            lose_events: None,
        })
    }

    /// The descriptor of the node `ino`.
    pub(super) fn fd(&self, ino: INodeNo) -> Result<Arc<OwnedFd>, Errno> {
        lock(&self.inodes)
            .nodes
            .get(&u64::from(ino))
            .map(|n| Arc::clone(&n.fd))
            .ok_or(Errno::ESTALE)
    }

    /// Add one lookup of the inode of `fd`, the entry `name` of `parent`,
    /// and return its node number. A known inode keeps its node, takes the
    /// new name, and `fd` closes.
    fn remember(
        &self,
        fd: OwnedFd,
        st: &libc::stat,
        parent: INodeNo,
        name: &OsStr,
    ) -> Result<u64, Errno> {
        let key = key_of(st);
        let mut inodes = lock(&self.inodes);
        if let Some(id) = inodes.by_key.get(&key).copied() {
            if let Some(node) = inodes.nodes.get_mut(&id) {
                node.lookups = node.lookups.saturating_add(1);
                let moved = node.parent != u64::from(parent) || node.name != name;
                if id != u64::from(INodeNo::ROOT) {
                    inodes.set_entry(id, u64::from(parent), name);
                }
                drop(inodes);
                if moved {
                    // The node has a new path (a rename on the host, or a
                    // second name), so each decided open of it must be
                    // checked again, as after a FUSE rename.
                    lock(&self.static_opens).clear();
                }
                return Ok(id);
            }
        }
        let id = inodes.next;
        inodes.next = id.checked_add(1).ok_or(Errno::ENOSPC)?;
        inodes.nodes.insert(
            id,
            Node {
                fd: Arc::new(fd),
                key,
                lookups: 1,
                parent: u64::from(parent),
                name: name.to_owned(),
            },
        );
        inodes.by_key.insert(key, id);
        inodes
            .by_entry
            .insert((u64::from(parent), name.to_owned()), id);
        Ok(id)
    }

    /// The path of the node `ino` on the host, from its chain of parents.
    pub(super) fn path(&self, ino: INodeNo) -> Result<PathBuf, Errno> {
        let Some(policy) = &self.policy else {
            return Ok(PathBuf::new());
        };
        let inodes = lock(&self.inodes);
        let mut names: Vec<&OsStr> = Vec::new();
        let mut id = u64::from(ino);
        while id != u64::from(INodeNo::ROOT) {
            let node = inodes.nodes.get(&id).ok_or(Errno::ESTALE)?;
            if names.len() >= MAX_DEPTH {
                return Err(Errno::ELOOP);
            }
            names.push(&node.name);
            id = node.parent;
        }
        let mut path = policy.area.clone();
        path.extend(names.iter().rev());
        Ok(path)
    }

    /// Give the node of the inode `key` the entry `newname` of `newparent`,
    /// after a rename.
    pub(super) fn moved(&self, key: InodeKey, newparent: INodeNo, newname: &OsStr) {
        let mut inodes = lock(&self.inodes);
        if let Some(id) = inodes.by_key.get(&key).copied() {
            inodes.set_entry(id, u64::from(newparent), newname);
        }
    }

    /// Remove `count` lookups of the node `ino`. The root never goes.
    pub(super) fn forget(&self, ino: INodeNo, count: u64) {
        let id = u64::from(ino);
        if ino == INodeNo::ROOT {
            return;
        }
        let mut inodes = lock(&self.inodes);
        let gone = match inodes.nodes.get_mut(&id) {
            Some(node) => {
                node.lookups = node.lookups.saturating_sub(count);
                (node.lookups == 0).then_some(node.key)
            }
            None => None,
        };
        if let Some(key) = gone {
            if let Some(node) = inodes.nodes.remove(&id) {
                let entry = (node.parent, node.name);
                if inodes.by_entry.get(&entry) == Some(&id) {
                    inodes.by_entry.remove(&entry);
                }
            }
            if inodes.by_key.get(&key) == Some(&id) {
                inodes.by_key.remove(&key);
            }
            drop(inodes);
            self.unwatch(id);
        }
    }

    /// Remember the node of `fd`, the entry `name` of `parent`, and give
    /// its attributes.
    pub(super) fn entry(
        &self,
        fd: OwnedFd,
        parent: INodeNo,
        name: &OsStr,
    ) -> Result<FileAttr, Errno> {
        let st = stat_fd(fd.as_fd())?;
        let id = self.remember(fd, &st, parent, name)?;
        Ok(attr_of(id, &st))
    }
}
