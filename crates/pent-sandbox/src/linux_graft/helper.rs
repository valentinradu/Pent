//! The loop of the graft helper. It reads each request of pent, does the
//! graft, and writes the reply. Each function here is async-signal-safe.

use std::os::fd::RawFd;

use super::access::GraftAccess;
use super::close;
use super::grafter::{valid_area, valid_relative, MAX_GRAFT_PATH, MAX_HOLES};
use super::mount::{attach_hole, clone_tree, move_mount, open_area, open_beneath};
use crate::linux_fdpass::{self, MAX_FDS};

/// The longest time between two calls of the `tick` of [`serve_grafts`].
const TICK_INTERVAL_MS: libc::c_int = 250;

/// Serve the graft requests on `ctl` until the process `child` ends. Runs
/// in the helper, after `fork`, so it is async-signal-safe: it uses only
/// raw system calls on fixed buffers.
///
/// The helper becomes non-dumpable first, so that no process of the user
/// can read its memory or its descriptors through `ptrace` or `/proc`.
///
/// When `tick` is given, the helper calls it at least one time in each
/// [`TICK_INTERVAL_MS`], also when no request comes. The stub uses it to
/// reap its finished children while it serves.
pub(crate) fn serve_grafts(ctl: RawFd, child: libc::pid_t, mut tick: Option<&mut dyn FnMut()>) {
    // SAFETY: prctl(2) with integer arguments only.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    // SAFETY: pidfd_open(2) takes integers.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, child, 0) };
    let Ok(pidfd) = libc::c_int::try_from(pidfd) else {
        return;
    };
    if pidfd < 0 {
        // Without a pidfd the helper cannot see the end of the child, so
        // it serves nothing; each graft then fails with `HelperGone`.
        return;
    }
    let mut ctl_open = true;
    loop {
        let mut fds = [
            libc::pollfd {
                fd: pidfd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if ctl_open { ctl } else { -1 },
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let timeout = if tick.is_some() { TICK_INTERVAL_MS } else { -1 };
        // SAFETY: `fds` is a valid array of two entries.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout) };
        // Read the error before the tick, which can change `errno`.
        let interrupted =
            n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted;
        if let Some(tick) = tick.as_mut() {
            tick();
        }
        if n < 0 {
            if interrupted {
                continue;
            }
            break;
        }
        let [child_end, request] = fds;
        if child_end.revents != 0 {
            break;
        }
        if request.revents & libc::POLLIN != 0 {
            if !serve_one(ctl) {
                ctl_open = false;
            }
        } else if request.revents != 0 {
            // Pent closed its end: no more requests.
            ctl_open = false;
        }
    }
    close(pidfd);
}

/// Read one request from `ctl`, do it, and write the reply. Returns false
/// when the channel is closed. Async-signal-safe.
fn serve_one(ctl: RawFd) -> bool {
    // The access byte, the area, a NUL byte, the relative path, and a NUL
    // byte before each hole.
    let mut buf = [0u8; 4 * MAX_GRAFT_PATH + 3];
    let mut fds = [-1; MAX_FDS];
    // SAFETY: `ctl` is an open socket.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let (len, count) = match unsafe { linux_fdpass::recv_with_fds(ctl, &mut buf, &mut fds) } {
        Ok((0, _)) => return false,
        Ok(got) => got,
        Err(e) => return reply(ctl, e.raw_os_error().unwrap_or(libc::EPROTO)),
    };
    let result = match (buf.get(..len), fds.get(..count)) {
        (Some([access, rest @ ..]), Some(&[source])) => {
            let mut parts = rest.splitn(3, |b| *b == 0);
            let (area, path) = (parts.next().unwrap_or_default(), parts.next());
            let holes = Holes::parse(parts.next().unwrap_or_default());
            match (GraftAccess::from_byte(*access), path, holes) {
                (Some(access), Some(path), Some(holes))
                    if valid_area(area) && valid_relative(path) =>
                {
                    graft(source, area, path, &holes, access)
                }
                _ => Err(libc::EINVAL),
            }
        }
        _ => Err(libc::EPROTO),
    };
    for fd in fds.iter().take(count) {
        close(*fd);
    }
    reply(ctl, result.err().unwrap_or(0))
}

/// Write the reply `errno` (0 for success). Returns false when the channel
/// is closed. Async-signal-safe.
fn reply(ctl: RawFd, errno: i32) -> bool {
    // SAFETY: `ctl` is an open socket.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { linux_fdpass::write_all(ctl, &errno.to_ne_bytes()) }.is_ok()
}

/// Graft `rel` of the real directory `source` over `rel` of the area
/// `area`, which the helper finds in its mount namespace. Each hole (a
/// path below `rel`) gets the FUSE node of its place back, so FUSE keeps
/// serving it. The helper builds the whole tree while it is detached and
/// mounts it at the end, so a hole is never native, not for a moment.
/// When a step fails, nothing is mounted. Async-signal-safe.
fn graft(
    source: RawFd,
    area: &[u8],
    rel: &[u8],
    holes: &Holes<'_>,
    access: GraftAccess,
) -> Result<(), i32> {
    let src = open_beneath(source, rel)?;
    let tree = clone_tree(src, access);
    close(src);
    let tree = tree?;
    // The root of the area in the mount namespace of the helper: the FUSE
    // root, or a graft on it.
    let root = match open_area(area) {
        Ok(fd) => fd,
        Err(e) => {
            close(tree);
            return Err(e);
        }
    };
    let result = holes
        .iter()
        .try_for_each(|hole| attach_hole(root, rel, hole, tree))
        // The lookup of the target goes through FUSE; pent answers it in
        // another thread.
        .and_then(|()| open_beneath(root, rel))
        .and_then(|dst| {
            let moved = move_mount(tree, dst);
            close(dst);
            moved
        });
    close(root);
    close(tree);
    result
}

/// The holes of a request: at most [`MAX_HOLES`] paths, each relative to
/// the width.
struct Holes<'a> {
    paths: [&'a [u8]; MAX_HOLES],
    count: usize,
}

impl<'a> Holes<'a> {
    /// Split `rest` at each NUL byte. Returns `None` for too many holes or
    /// for a path that is not relative.
    fn parse(rest: &'a [u8]) -> Option<Self> {
        let mut holes = Self {
            paths: [&[]; MAX_HOLES],
            count: 0,
        };
        if rest.is_empty() {
            return Some(holes);
        }
        for path in rest.split(|b| *b == 0) {
            if path.is_empty() || !valid_relative(path) {
                return None;
            }
            let slot = holes.paths.get_mut(holes.count)?;
            *slot = path;
            holes.count = holes.count.saturating_add(1);
        }
        Some(holes)
    }

    fn iter(&self) -> impl Iterator<Item = &'a [u8]> + '_ {
        self.paths.iter().take(self.count).copied()
    }
}
