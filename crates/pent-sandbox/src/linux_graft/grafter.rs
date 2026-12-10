//! The pent side of the channel to the graft helper. Pent checks each
//! request, sends it with the source of its area, and reads the reply.

use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use thiserror::Error;

use super::access::GraftAccess;
use super::plan::writable_holes;
use crate::linux_fdpass;

/// The longest relative path of a graft, in bytes.
pub(super) const MAX_GRAFT_PATH: usize = 4096;

/// The most holes of one graft.
pub(super) const MAX_HOLES: usize = 16;

/// An error of a graft.
#[derive(Debug, Error)]
pub(crate) enum GraftError {
    /// The path is not relative, or it has an empty, `.` or `..` component.
    #[error("the path of a graft must be relative, with no `.` or `..`: {0}")]
    BadPath(PathBuf),
    /// No area has this number.
    #[cfg(test)]
    #[error("no FUSE area has the number {0}")]
    NoArea(usize),
    /// The helper ended, so no graft is possible.
    #[error("the graft helper is gone")]
    HelperGone,
    /// The request or the reply did not go through.
    #[error("cannot reach the graft helper: {0}")]
    Channel(#[source] std::io::Error),
    /// The helper refused the graft, or a system call of the graft failed.
    #[error("the graft failed: {0}")]
    Failed(#[source] std::io::Error),
}

/// Return true if `rel` is a relative path for a graft: empty (the root of
/// the area), or components with no empty, `.` or `..` component and no
/// NUL byte. Async-signal-safe.
pub(super) fn valid_relative(rel: &[u8]) -> bool {
    if rel.is_empty() {
        return true;
    }
    if rel.len() > MAX_GRAFT_PATH || rel.contains(&0) {
        return false;
    }
    rel.split(|b| *b == b'/')
        .all(|c| !c.is_empty() && c != b"." && c != b"..")
}

/// The channel to the graft helper of one sandbox.
pub(crate) struct Grafter {
    pub(super) ctl: Mutex<OwnedFd>,
}

impl Grafter {
    /// A grafter with no helper, for a test that grafts nothing: each
    /// graft fails.
    ///
    /// # Errors
    /// Returns the error of the open of `/dev/null`.
    #[cfg(test)]
    pub(crate) fn for_test() -> std::io::Result<Self> {
        let null = std::fs::File::open("/dev/null")?;
        Ok(Self {
            ctl: Mutex::new(OwnedFd::from(null)),
        })
    }

    /// Graft `rel` of the area `area`, whose real directory is `source`.
    /// Each path of `holes` (relative to `rel`) keeps its FUSE node; in a
    /// graft that can write, each hole goes up to its first component
    /// ([`writable_holes`]).
    ///
    /// # Errors
    /// Returns [`GraftError::BadPath`] for a bad path,
    /// [`GraftError::HelperGone`] when the session ended, and
    /// [`GraftError::Failed`] with the error of the helper.
    pub(crate) fn graft(
        &self,
        source: BorrowedFd<'_>,
        area: &Path,
        rel: &Path,
        holes: &[PathBuf],
        access: GraftAccess,
    ) -> Result<(), GraftError> {
        let bytes = rel.as_os_str().as_bytes();
        let area_bytes = area.as_os_str().as_bytes();
        if !valid_relative(bytes) || !valid_area(area_bytes) || holes.len() > MAX_HOLES {
            return Err(GraftError::BadPath(rel.to_path_buf()));
        }
        let mut msg = Vec::with_capacity(
            bytes
                .len()
                .saturating_add(area_bytes.len())
                .saturating_add(2),
        );
        msg.push(access.byte());
        msg.extend_from_slice(area_bytes);
        msg.push(0);
        msg.extend_from_slice(bytes);
        let holes = if access.parts().0 {
            writable_holes(holes)
        } else {
            holes.to_vec()
        };
        for hole in &holes {
            let hole_bytes = hole.as_os_str().as_bytes();
            if hole_bytes.is_empty() || !valid_relative(hole_bytes) {
                return Err(GraftError::BadPath(hole.clone()));
            }
            msg.push(0);
            msg.extend_from_slice(hole_bytes);
        }
        // One request at a time: the reply carries no number.
        let ctl = self.ctl.lock().unwrap_or_else(PoisonError::into_inner);
        let fds = [source.as_raw_fd()];
        // SAFETY: the socket and the descriptor are open.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        match unsafe { linux_fdpass::send_with_fds(ctl.as_raw_fd(), &msg, &fds) } {
            Ok(()) => {}
            Err(e) if peer_gone(&e) => return Err(GraftError::HelperGone),
            Err(e) => return Err(GraftError::Channel(e)),
        }
        let mut reply = [0u8; 4];
        // SAFETY: the socket is open.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        match unsafe { linux_fdpass::read_message(ctl.as_raw_fd(), &mut reply) } {
            Ok(true) => {}
            Ok(false) => return Err(GraftError::HelperGone),
            Err(e) if peer_gone(&e) => return Err(GraftError::HelperGone),
            Err(e) => return Err(GraftError::Channel(e)),
        }
        match i32::from_ne_bytes(reply) {
            0 => Ok(()),
            errno => Err(GraftError::Failed(std::io::Error::from_raw_os_error(errno))),
        }
    }
}

/// Return true if `e` says that the peer of the socket is gone.
fn peer_gone(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EPIPE | libc::ECONNRESET | libc::ENOTCONN)
    )
}

/// Return true if `area` is an absolute path with no empty, `.` or `..`
/// component and no NUL byte. Async-signal-safe.
pub(super) fn valid_area(area: &[u8]) -> bool {
    match area.strip_prefix(b"/") {
        Some(rest) => !rest.is_empty() && valid_relative(rest),
        None => false,
    }
}
