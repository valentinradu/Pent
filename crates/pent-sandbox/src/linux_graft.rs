//! The FUSE areas and the graft helper (design, sections 5.4 and 5.5).
//!
//! Pent covers each area outside the base with its FUSE server. On an
//! answer "allow", the helper grafts the real subtree over the FUSE
//! directory, so each later access goes to the real filesystem.
//!
//! - **The areas.** In the `pre_exec` hook, after the other mounts, the
//!   child opens an `O_PATH` descriptor of each area (the source), mounts
//!   FUSE over it ([`mount_fuse`](crate::linux_fuse::mount_fuse)), and opens the FUSE root (the target).
//!   It sends the three descriptors to pent, which serves the FUSE
//!   connection in a thread that starts before the spawn. The child then
//!   does one `stat` of each FUSE root (FU-8) before the program starts.
//! - **The helper** is the outer supervisor of the session: the stub of the
//!   PID namespace, or one more fork when the session has no PID
//!   namespace. It is in the user namespace and the mount namespace of the
//!   session, it keeps its capabilities there, and it never runs `exec`.
//!   It keeps no state: each request of pent carries the source of its
//!   area with `SCM_RIGHTS`, the path of the area and a relative path. The
//!   helper finds the target in its mount namespace, so pent holds no
//!   descriptor of a FUSE root: such a descriptor would keep the FUSE
//!   mount, and the session of its server, alive after the run.
//! - **A graft** is `open_tree(OPEN_TREE_CLONE | AT_RECURSIVE)` of the real
//!   subtree, `mount_setattr(MOUNT_ATTR_RDONLY)` for a read grant, and
//!   `move_mount` over the FUSE directory. `AT_RECURSIVE` keeps each mount
//!   below the subtree, so a mask of pent inside it stays.
//! - **The program** runs in a nested user namespace, so it has no
//!   capability over the mounts of the session.

mod access;
mod areas;
mod grafter;
mod helper;
mod mount;
mod plan;

use std::os::fd::RawFd;

pub(crate) use access::GraftAccess;
pub(crate) use areas::{FileAreas, FileAreasChild, FileAreasSetup, FilePolicy};
pub(crate) use grafter::Grafter;
pub(crate) use helper::serve_grafts;
pub(crate) use plan::graft_plans;

/// Close `fd`. Async-signal-safe.
fn close(fd: RawFd) {
    // SAFETY: the caller owns `fd`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::close(fd) };
}

#[cfg(test)]
mod tests;
