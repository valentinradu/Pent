//! The `resolv.conf` of the proxy: the path at which the child must find
//! it (NET-5), and the bind that puts it there.

use super::binds::{BindAccess, BindKind, ForcedMode, OnFailure, PrivateBind};
use super::mounts::to_cstring;
use super::private::{mount_point_parents, PRIVATE_DIRS};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicI32;

/// The path that the C library reads to find the resolver.
pub(super) const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";

/// The limit on the length of the symbolic link chain of [`RESOLV_CONF_PATH`].
///
/// A real host has one link (`/etc/resolv.conf` to
/// `/run/systemd/resolve/stub-resolv.conf`) or two. The limit stops a loop.
const RESOLV_LINK_LIMIT: usize = 8;

/// The mode of each directory that pent makes above the `resolv.conf` of the
/// child. Every program of the child must be able to walk through it.
const RESOLV_DIR_MODE: libc::mode_t = 0o755;

/// The mode of the mount point of the `resolv.conf` of the child. Every
/// program of the child must be able to read the file.
const RESOLV_FILE_MODE: libc::mode_t = 0o644;

/// Join the target of a symbolic link to the directory of the link and
/// remove each `.` and `..` component ([`pent_rules::lexical_normal`]).
///
/// The function reads nothing from the file system. A `..` after the root
/// stays at the root, as the kernel also does. The chain starts at an
/// absolute path, so each link here is absolute.
fn join_link_target(link: &Path, target: &Path) -> PathBuf {
    let joined = match link.parent() {
        Some(dir) if target.is_relative() => dir.join(target),
        _ => target.to_path_buf(),
    };
    pent_rules::lexical_normal(&joined)
}

/// Return true when a private tmpfs of [`PRIVATE_DIRS`] covers `path`.
fn in_private_dir(path: &Path) -> bool {
    PRIVATE_DIRS
        .iter()
        .any(|dir| path.starts_with(Path::new(dir.path)))
}

/// Follow the symbolic link chain of `link` and return the path at which the
/// child must find its `resolv.conf`.
///
/// `read_link` gives the target of a symbolic link, or `None` when the path
/// is not a link. The parameter keeps the function free of the layout of the
/// host, so a test gives the layout of Ubuntu as data.
///
/// The function returns `None` in two cases:
///
/// - The chain is longer than [`RESOLV_LINK_LIMIT`] steps. A loop ends here.
/// - A link inside a private directory points out of every private
///   directory. Pent owns only the tmpfs of [`PRIVATE_DIRS`]; it must not
///   put the file of the proxy at a path of the host that it does not
///   control.
///
/// The caller then leaves `/etc/resolv.conf` as it is. The child has no
/// resolver and each name lookup fails, which is the closed state.
pub(super) fn resolv_link_target(
    link: &Path,
    read_link: impl Fn(&Path) -> Option<PathBuf>,
) -> Option<PathBuf> {
    let mut current = link.to_path_buf();
    let mut inside = in_private_dir(&current);
    for _ in 0..RESOLV_LINK_LIMIT {
        let Some(target) = read_link(&current) else {
            // The path is not a symbolic link: it is the end of the chain.
            return Some(current);
        };
        let next = join_link_target(&current, &target);
        let next_inside = in_private_dir(&next);
        if inside && !next_inside {
            return None;
        }
        inside = next_inside;
        current = next;
    }
    None
}

/// Return the path at which the child must find its `resolv.conf` on this
/// host, and `None` when pent cannot give the child a resolver.
///
/// Pent makes a mount point only inside a directory that it covers with a
/// tmpfs of its own. Outside such a directory the file must exist already:
/// pent does not write in the `/etc` of the host. A host with no
/// `/etc/resolv.conf` therefore keeps no resolver in the sandbox, and each
/// name lookup of the child fails. The function writes a warning in that
/// case, because the state must be a decision and not a surprise.
pub(super) fn resolv_mount_point() -> Option<PathBuf> {
    let Some(target) = resolv_link_target(Path::new(RESOLV_CONF_PATH), |path| {
        std::fs::read_link(path).ok()
    }) else {
        tracing::warn!(
            "the symbolic link chain of {RESOLV_CONF_PATH} is too long or leaves the private \
             directories of pent: the child gets no resolver, and each name lookup fails"
        );
        return None;
    };
    if in_private_dir(&target) || target.exists() {
        return Some(target);
    }
    tracing::warn!(
        "{} does not exist, and pent does not write in the /etc of the host: the child gets \
         no resolver, and each name lookup fails",
        target.display()
    );
    None
}

/// Return the bind that puts the `resolv.conf` of the proxy at `target`.
///
/// `target` comes from [`resolv_mount_point`]: it is `/etc/resolv.conf` itself on
/// a host where that path is a plain file, and the target of the link on a
/// host with `systemd-resolved`, where `/etc/resolv.conf` points into
/// `/run`. A tmpfs of `covered` then hides the target, so the child first
/// makes the directory chain and an empty file inside the tmpfs, and binds
/// the file of pent onto it. A directory and a mount point that the child
/// makes itself get the mode [`RESOLV_DIR_MODE`] and the mode
/// [`RESOLV_FILE_MODE`], whatever the umask of the parent is, so that every
/// program of the child can read the file. A path that is there already
/// belongs to the host and keeps its mode.
pub(super) fn resolv_bind(
    source: &Path,
    target: &Path,
    covered: &[PathBuf],
) -> Option<PrivateBind> {
    let parents = covered
        .iter()
        .find(|c| target.starts_with(c))
        .map(|root| mount_point_parents(target, root))
        .unwrap_or_default();
    Some(PrivateBind {
        source: to_cstring(source)?,
        source_fd: AtomicI32::new(-1),
        target: to_cstring(target)?,
        parents,
        kind: BindKind::File,
        access: BindAccess::ReadOnly,
        on_failure: OnFailure::Warn,
        forced_mode: Some(ForcedMode {
            dir: RESOLV_DIR_MODE,
            file: RESOLV_FILE_MODE,
        }),
    })
}
