//! The start of a FUSE session: the `INIT` exchange, the reader threads
//! and the thread of the watches. A request runs at once or goes to the
//! pool of workers.

use fuser::{Config, Session, SessionACL};
use std::os::fd::OwnedFd;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread::JoinHandle;

use super::policy::AreaPolicy;
use super::pool::Pool;
use super::watch::watch_loop;
use super::{FuseError, FuseTree, Tree};

/// A running FUSE server.
///
/// The session ends by itself when the mount namespace goes, so pent does
/// not wait for it. Only the tests wait.
pub(crate) struct FuseServer {
    #[cfg_attr(not(test), allow(dead_code))] // Only the tests wait.
    thread: JoinHandle<std::io::Result<()>>,
}

impl FuseServer {
    /// Wait until the session ends. The session ends when the kernel closes
    /// the connection: the mount goes away with the last process of its
    /// mount namespace.
    ///
    /// # Errors
    /// Returns [`FuseError::Session`] if the session failed, or
    /// [`FuseError::Panicked`] if its thread panicked.
    #[cfg(test)]
    pub(crate) fn wait(self) -> Result<(), FuseError> {
        match self.thread.join() {
            Ok(result) => result.map_err(FuseError::Session),
            Err(_) => Err(FuseError::Panicked),
        }
    }
}

/// Serve the real directory `root` on the FUSE connection `dev`.
///
/// `dev` is the descriptor that [`mount_fuse`](super::mount_fuse) returned, and `root` is a
/// descriptor of the real directory (`O_PATH` is enough). With a `policy`,
/// the server refuses each access that the policy does not give; without
/// one it serves each access. The function does the `INIT` exchange, and
/// then it serves the requests in a new thread.
///
/// # Errors
/// Returns [`FuseError::Root`] if `root` is not readable,
/// [`FuseError::Handshake`] if the `INIT` exchange fails, or
/// [`FuseError::Thread`] if the session thread does not start.
pub(crate) fn serve(
    dev: OwnedFd,
    root: OwnedFd,
    policy: Option<AreaPolicy>,
) -> Result<FuseServer, FuseError> {
    serve_tree(dev, FuseTree::new(root, policy).map_err(FuseError::Root)?)
}

/// The allocations from this size up get their own mapping (glibc
/// `M_MMAP_THRESHOLD`).
#[cfg(target_env = "gnu")]
const MMAP_THRESHOLD: libc::c_int = 1024 * 1024;

/// Keep each large allocation in its own mapping.
///
/// Each reader thread of `fuser` allocates a zeroed buffer of 16 MiB. After
/// the first free of such a buffer, glibc raises its threshold, and the next
/// buffers come from a heap, where `calloc` writes the zeros: each buffer is
/// then in memory, and the heaps keep it after the free. A run with a few
/// areas used more than 1 GiB in this way. With a fixed threshold, each
/// buffer is a new mapping: the kernel gives only the pages that a request
/// touches, and the free returns the mapping. The setting holds for the
/// whole process, and it changes only where large blocks come from.
pub(super) fn keep_large_buffers_in_mmap() {
    #[cfg(target_env = "gnu")]
    {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            // SAFETY: mallopt(3) with integer arguments only.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let set = unsafe { libc::mallopt(libc::M_MMAP_THRESHOLD, MMAP_THRESHOLD) };
            if set != 1 {
                tracing::debug!(
                    "glibc refused the mmap threshold; FUSE buffers can use more memory"
                );
            }
        });
    }
}

pub(super) fn serve_tree(dev: OwnedFd, tree: FuseTree) -> Result<FuseServer, FuseError> {
    keep_large_buffers_in_mmap();
    let shared = Arc::clone(&tree.tree);
    // Several threads read the requests, so the operations that run at
    // once (`FuseTree::now`) still run in parallel. Each thread has its own
    // copy of the descriptor (`FUSE_DEV_IOC_CLONE`).
    let readers = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 8));
    let mut config = Config::default();
    config.n_threads = Some(readers);
    config.clone_fd = true;
    let session =
        Session::from_fd(tree, dev, SessionACL::Owner, config).map_err(FuseError::Handshake)?;
    // The negative cache needs the notifier, and the notifier needs the
    // session; a second `set` cannot happen.
    let _ = shared.notifier.set(session.notifier());
    if let Some(watches) = &shared.watches {
        let fd = Arc::clone(&watches.fd);
        let tree = Arc::downgrade(&shared);
        // Without the thread no entry is dropped: the tree then gives no
        // negative entry (`Watches::running`).
        if std::thread::Builder::new()
            .name("pent-fuse-watch".to_string())
            .spawn(move || watch_loop(&fd, &tree))
            .is_ok()
        {
            watches.running.store(true, Ordering::Release);
        }
    }
    let thread = std::thread::Builder::new()
        .name("pent-fuse".to_string())
        .spawn(move || session.run())
        .map_err(FuseError::Thread)?;
    Ok(FuseServer { thread })
}

impl FuseTree {
    pub(super) fn new(root: OwnedFd, policy: Option<AreaPolicy>) -> std::io::Result<Self> {
        Ok(Self::of(Arc::new(Tree::new(root, policy)?)))
    }

    pub(super) fn of(tree: Arc<Tree>) -> Self {
        Self {
            tree,
            pool: Arc::new(Pool::default()),
        }
    }

    /// Run `job` at once, in the thread that read the request: for an
    /// operation that never asks and never waits long (the handle or the
    /// node exists already). The session reads with several threads, so
    /// such operations still run in parallel.
    pub(super) fn now<F>(&self, job: F)
    where
        F: FnOnce(&Tree),
    {
        job(&self.tree);
    }

    /// Run `job` in a worker of the pool: for an operation that can ask a
    /// question or wait.
    pub(super) fn spawn<F>(&self, job: F)
    where
        F: FnOnce(&Tree) + Send + 'static,
    {
        self.pool.submit(&self.tree, Box::new(job));
    }
}
