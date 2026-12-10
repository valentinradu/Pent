//! The system calls of a graft: `openat2`, `open_tree`, `mount_setattr`
//! and `move_mount`. Each function here is async-signal-safe.

use std::os::fd::RawFd;

use super::access::GraftAccess;
use super::close;
use super::grafter::MAX_GRAFT_PATH;
use crate::linux_unixconn::errno;

/// `OPEN_TREE_CLONE` of `open_tree(2)`.
const OPEN_TREE_CLONE: libc::c_uint = 1;
/// `MOVE_MOUNT_F_EMPTY_PATH` of `move_mount(2)`: the source is the
/// descriptor itself.
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 0x04;
/// `MOVE_MOUNT_T_EMPTY_PATH` of `move_mount(2)`: the target is the
/// descriptor itself.
const MOVE_MOUNT_T_EMPTY_PATH: libc::c_uint = 0x40;

/// `struct mount_attr` of `mount_setattr(2)`.
#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

/// `struct open_how` of `openat2(2)`.
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Open `rel` below `dir` with `O_PATH`, with no symbolic link and no step
/// out of `dir`. Async-signal-safe.
pub(super) fn open_beneath(dir: RawFd, rel: &[u8]) -> Result<RawFd, i32> {
    open_resolved(
        dir,
        rel,
        libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS,
    )
}

/// Open the absolute path `area` with `O_PATH`, with no symbolic link.
/// Async-signal-safe.
pub(super) fn open_area(area: &[u8]) -> Result<RawFd, i32> {
    open_resolved(
        libc::AT_FDCWD,
        area,
        libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS,
    )
}

/// `openat2(2)` of `rel` below `dir` with `O_PATH` and the resolve flags
/// `resolve`. Async-signal-safe.
fn open_resolved(dir: RawFd, rel: &[u8], resolve: u64) -> Result<RawFd, i32> {
    let mut path = [0u8; MAX_GRAFT_PATH + 2];
    let text: &[u8] = if rel.is_empty() { b"." } else { rel };
    let Some(slot) = path.get_mut(..text.len()) else {
        return Err(libc::ENAMETOOLONG);
    };
    slot.copy_from_slice(text);
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve,
    };
    // SAFETY: `path` is NUL-terminated (the buffer is longer than the
    // text), and `how` is a valid `open_how` of its own size.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir,
            path.as_ptr(),
            &raw const how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    match libc::c_int::try_from(fd) {
        Ok(fd) if fd >= 0 => Ok(fd),
        _ => Err(errno()),
    }
}

/// Put the FUSE node of `hole` back over its place in the detached `tree`:
/// clone the FUSE subtree at `rel/hole` below `root` (the graft is not
/// mounted yet, so the path still reaches FUSE), and move the clone onto
/// `hole` inside the tree. Async-signal-safe.
pub(super) fn attach_hole(root: RawFd, rel: &[u8], hole: &[u8], tree: RawFd) -> Result<(), i32> {
    let mut full = [0u8; MAX_GRAFT_PATH + 1];
    let mut len = 0usize;
    let sep: &[u8] = if rel.is_empty() { b"" } else { b"/" };
    for part in [rel, sep, hole] {
        let Some(slot) = full.get_mut(len..len.saturating_add(part.len())) else {
            return Err(libc::ENAMETOOLONG);
        };
        slot.copy_from_slice(part);
        len = len.saturating_add(part.len());
    }
    let fuse = open_beneath(root, full.get(..len).unwrap_or_default())?;
    let flags =
        OPEN_TREE_CLONE | libc::O_CLOEXEC as libc::c_uint | libc::AT_EMPTY_PATH as libc::c_uint;
    // SAFETY: the empty path is NUL-terminated; the rest are integers.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let clone = unsafe { libc::syscall(libc::SYS_open_tree, fuse, c"".as_ptr(), flags) };
    close(fuse);
    let clone = match libc::c_int::try_from(clone) {
        Ok(fd) if fd >= 0 => fd,
        _ => return Err(errno()),
    };
    let result = open_beneath(tree, hole).and_then(|at| {
        let moved = move_mount(clone, at);
        close(at);
        moved
    });
    close(clone);
    result
}

/// Clone the tree at `src` with each mount below it, and give it the
/// attributes of `access`. Async-signal-safe.
pub(super) fn clone_tree(src: RawFd, access: GraftAccess) -> Result<RawFd, i32> {
    // `AT_RECURSIVE` keeps each mount below the subtree: a mask of pent in
    // it stays.
    let flags = OPEN_TREE_CLONE
        | libc::O_CLOEXEC as libc::c_uint
        | libc::AT_RECURSIVE as libc::c_uint
        | libc::AT_EMPTY_PATH as libc::c_uint;
    // SAFETY: the empty path is NUL-terminated; the rest are integers.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let tree = unsafe { libc::syscall(libc::SYS_open_tree, src, c"".as_ptr(), flags) };
    let tree = match libc::c_int::try_from(tree) {
        Ok(fd) if fd >= 0 => fd,
        _ => return Err(errno()),
    };
    let set = access.attributes();
    if set != 0 {
        let attr = MountAttr {
            attr_set: set,
            attr_clr: 0,
            propagation: 0,
            userns_fd: 0,
        };
        let flags = (libc::AT_EMPTY_PATH | libc::AT_RECURSIVE) as libc::c_uint;
        // SAFETY: the empty path is NUL-terminated, and `attr` is a valid
        // `mount_attr` of its own size.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe {
            libc::syscall(
                libc::SYS_mount_setattr,
                tree,
                c"".as_ptr(),
                flags,
                &raw const attr,
                std::mem::size_of::<MountAttr>(),
            )
        };
        if ret != 0 {
            let e = errno();
            close(tree);
            return Err(e);
        }
    }
    Ok(tree)
}

/// Mount the detached tree `tree` on `dst`. Async-signal-safe.
pub(super) fn move_mount(tree: RawFd, dst: RawFd) -> Result<(), i32> {
    // SAFETY: both paths are empty and NUL-terminated; the rest are
    // integers.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ret = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            tree,
            c"".as_ptr(),
            dst,
            c"".as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(errno())
    }
}
