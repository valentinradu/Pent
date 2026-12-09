//! The FUSE areas and the graft helper (design, sections 5.4 and 5.5).
//!
//! Pent covers each area outside the base with its FUSE server. On an
//! answer "allow", the helper grafts the real subtree over the FUSE
//! directory, so each later access goes to the real filesystem.
//!
//! - **The areas.** In the `pre_exec` hook, after the other mounts, the
//!   child opens an `O_PATH` descriptor of each area (the source), mounts
//!   FUSE over it ([`mount_fuse`]), and opens the FUSE root (the target).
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

use std::ffi::CString;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;

use thiserror::Error;

use crate::linux_fdpass::{self, MAX_FDS};
use crate::linux_fuse::{self, FuseServer};
use crate::linux_unixconn::errno;
use crate::SandboxError;

/// `OPEN_TREE_CLONE` of `open_tree(2)`.
const OPEN_TREE_CLONE: libc::c_uint = 1;
/// `MOVE_MOUNT_F_EMPTY_PATH` of `move_mount(2)`: the source is the
/// descriptor itself.
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 0x04;
/// `MOVE_MOUNT_T_EMPTY_PATH` of `move_mount(2)`: the target is the
/// descriptor itself.
const MOVE_MOUNT_T_EMPTY_PATH: libc::c_uint = 0x40;
/// `MOUNT_ATTR_RDONLY` of `mount_setattr(2)`.
const MOUNT_ATTR_RDONLY: u64 = 1;
/// `MOUNT_ATTR_NOEXEC` of `mount_setattr(2)`.
const MOUNT_ATTR_NOEXEC: u64 = 8;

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

/// The longest relative path of a graft, in bytes.
const MAX_GRAFT_PATH: usize = 4096;

/// The most holes of one graft.
const MAX_HOLES: usize = 16;

/// The access of a graft.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GraftAccess {
    /// Read and list (`MOUNT_ATTR_RDONLY` and `MOUNT_ATTR_NOEXEC`).
    Read,
    /// Read, list and run programs (`MOUNT_ATTR_RDONLY`).
    ReadExec,
    /// Read, list and write (`MOUNT_ATTR_NOEXEC`).
    Write,
    /// Each access of the real filesystem.
    WriteExec,
}

impl GraftAccess {
    const fn byte(self) -> u8 {
        match self {
            Self::Read => 0,
            Self::ReadExec => 1,
            Self::Write => 2,
            Self::WriteExec => 3,
        }
    }

    const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Read),
            1 => Some(Self::ReadExec),
            2 => Some(Self::Write),
            3 => Some(Self::WriteExec),
            _ => None,
        }
    }

    /// The attributes of `mount_setattr(2)` that the graft gets.
    const fn attributes(self) -> u64 {
        match self {
            Self::Read => MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOEXEC,
            Self::ReadExec => MOUNT_ATTR_RDONLY,
            Self::Write => MOUNT_ATTR_NOEXEC,
            Self::WriteExec => 0,
        }
    }

    /// The access of a graft of `kind`, or `None` for a kind that a graft
    /// cannot give alone: a listing would also give the content.
    pub(crate) const fn of_kind(kind: pent_rules::FileKind) -> Option<Self> {
        match kind {
            pent_rules::FileKind::Read => Some(Self::Read),
            pent_rules::FileKind::Exec => Some(Self::ReadExec),
            pent_rules::FileKind::Write => Some(Self::Write),
            pent_rules::FileKind::List => None,
        }
    }

    /// Return true if this access gives each access of `other`.
    const fn covers(self, other: Self) -> bool {
        let (w, x) = self.parts();
        let (ow, ox) = other.parts();
        (w || !ow) && (x || !ox)
    }

    /// Write and exec.
    const fn parts(self) -> (bool, bool) {
        match self {
            Self::Read => (false, false),
            Self::ReadExec => (false, true),
            Self::Write => (true, false),
            Self::WriteExec => (true, true),
        }
    }
}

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
fn valid_relative(rel: &[u8]) -> bool {
    if rel.is_empty() {
        return true;
    }
    if rel.len() > MAX_GRAFT_PATH || rel.contains(&0) {
        return false;
    }
    rel.split(|b| *b == b'/')
        .all(|c| !c.is_empty() && c != b"." && c != b"..")
}

/// One area that the FUSE server covers.
pub(crate) struct FuseArea {
    /// The path of the area.
    pub(crate) path: PathBuf,
    /// An `O_PATH` descriptor of the real directory, from the child.
    source: OwnedFd,
    /// The server of the area. The session ends with the mount namespace.
    _server: FuseServer,
}

/// The FUSE areas of a session and the channel to its graft helper.
// `pent run` grafts through the FUSE server and only drops this value after
// the spawn; the tests read it to graft by hand.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct FileAreas {
    areas: Vec<FuseArea>,
    grafter: Arc<Grafter>,
}

/// The channel to the graft helper of one sandbox.
pub(crate) struct Grafter {
    ctl: Mutex<OwnedFd>,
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
fn valid_area(area: &[u8]) -> bool {
    match area.strip_prefix(b"/") {
        Some(rest) => !rest.is_empty() && valid_relative(rest),
        None => false,
    }
}

#[cfg(test)]
impl FileAreas {
    /// The areas, in the order of [`crate::SandboxConfig::file_areas`].
    pub(crate) fn areas(&self) -> &[FuseArea] {
        &self.areas
    }

    /// Graft `rel` of the area number `area` over its FUSE directory.
    ///
    /// # Errors
    /// Returns [`GraftError::BadPath`] or [`GraftError::NoArea`] for a bad
    /// request, [`GraftError::HelperGone`] when the session ended, and
    /// [`GraftError::Failed`] with the error of the helper.
    pub(crate) fn graft(
        &self,
        area: usize,
        rel: &Path,
        access: GraftAccess,
    ) -> Result<(), GraftError> {
        let area = self.areas.get(area).ok_or(GraftError::NoArea(area))?;
        self.grafter
            .graft(area.source.as_fd(), &area.path, rel, &[], access)
    }
}

/// The policy of the FUSE areas of one sandbox.
pub(crate) struct FilePolicy {
    /// The grants, as Landlock rules without the rules of the FUSE roots.
    pub(crate) grants: Arc<crate::linux::AccessPolicy>,
    /// The decider of an access that the grants do not give.
    pub(crate) decider: Option<Arc<dyn crate::AccessDecider>>,
    /// The channel of the events of the run.
    pub(crate) events: Option<std::sync::mpsc::Sender<pent_rules::WatchEvent>>,
}

/// The parent side of the FUSE areas before and during the spawn.
pub(crate) struct FileAreasSetup {
    /// The ends of the child: the parent drops them after the spawn, so
    /// the receiver sees EOF if the child died before it sent the areas.
    child_fuse: OwnedFd,
    child_ctl: OwnedFd,
    grafter: Arc<Grafter>,
    receiver: JoinHandle<Result<Vec<FuseArea>, SandboxError>>,
}

/// The data of the `pre_exec` hook for the FUSE areas.
pub(crate) struct FileAreasChild {
    /// The socket that carries the descriptors of each area to pent.
    fuse_sock: RawFd,
    /// The socket of the graft helper.
    pub(crate) ctl: RawFd,
    /// The path of each area.
    areas: Vec<CString>,
}

impl FileAreasSetup {
    /// Make the sockets and start the thread that receives and serves the
    /// areas. Returns the setup and the data of the `pre_exec` hook. The
    /// thread must run during the spawn: the child waits for the first
    /// `GETATTR` of each root before the program starts.
    ///
    /// # Errors
    /// Returns `SpawnFailed` if a socket pair or the thread fails, and
    /// `InvalidConfig` for a path with a NUL byte.
    pub(crate) fn new(
        areas: &[PathBuf],
        policy: Option<FilePolicy>,
    ) -> Result<(Self, FileAreasChild), SandboxError> {
        let paths: Vec<CString> = areas
            .iter()
            .map(|p| {
                CString::new(p.as_os_str().as_bytes()).map_err(|_| {
                    SandboxError::InvalidConfig(format!("a FUSE area has a NUL byte: {p:?}"))
                })
            })
            .collect::<Result<_, _>>()?;
        let (fuse_parent, child_fuse) = linux_fdpass::seqpacket_pair()?;
        let (ctl, child_ctl) = linux_fdpass::seqpacket_pair()?;
        let grafter = Arc::new(Grafter {
            ctl: Mutex::new(ctl),
        });
        let owned: Vec<PathBuf> = areas.to_vec();
        let theirs = Arc::clone(&grafter);
        let receiver = std::thread::Builder::new()
            .name("pent-fuse-areas".to_string())
            .spawn(move || {
                let areas = receive_areas(&fuse_parent, owned, policy, &theirs);
                // The child waits for this byte before the program starts:
                // after the grafts of the grants, or after a failure. A
                // child that is gone gives an error here, which means
                // nothing.
                // SAFETY: the socket is open.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let _ = unsafe { linux_fdpass::write_all(fuse_parent.as_raw_fd(), b"g") };
                areas
            })
            .map_err(SandboxError::SpawnFailed)?;
        let child = FileAreasChild {
            fuse_sock: child_fuse.as_raw_fd(),
            ctl: child_ctl.as_raw_fd(),
            areas: paths,
        };
        let setup = Self {
            child_fuse,
            child_ctl,
            grafter,
            receiver,
        };
        Ok((setup, child))
    }

    /// Finish after the spawn: drop the ends of the child and take the
    /// areas from the receiver.
    ///
    /// # Errors
    /// Returns the error of the receiver.
    pub(crate) fn finish(self) -> Result<FileAreas, SandboxError> {
        drop(self.child_fuse);
        drop(self.child_ctl);
        let areas = self.receiver.join().map_err(|_| {
            SandboxError::SpawnFailed(std::io::Error::other("the FUSE receiver panicked"))
        })??;
        Ok(FileAreas {
            areas,
            grafter: self.grafter,
        })
    }
}

/// Receive the two descriptors of each area and serve its FUSE
/// connection, with the policy of the grants when there is one. Then graft
/// the grants of the policy (see [`start_grafts`]).
fn receive_areas(
    sock: &OwnedFd,
    paths: Vec<PathBuf>,
    policy: Option<FilePolicy>,
    grafter: &Arc<Grafter>,
) -> Result<Vec<FuseArea>, SandboxError> {
    let lost = |what: &str| SandboxError::SpawnFailed(std::io::Error::other(what.to_string()));
    // The first message holds the `/proc` of the child.
    let Some(mut first) = linux_fdpass::recv_fds(sock).map_err(SandboxError::SpawnFailed)? else {
        return Err(lost("the child sent no /proc"));
    };
    let proc_dir = first.pop().map(Arc::new);
    let shared = policy.map(|p| {
        (
            p.grants,
            Arc::new(linux_fuse::FileContext {
                decider: p.decider,
                events: p.events,
                proc_dir,
                grafter: Arc::clone(grafter),
                grafted: Mutex::new(std::collections::HashSet::new()),
            }),
        )
    });
    let mut areas = Vec::with_capacity(paths.len());
    for path in paths {
        let Some(fds) = linux_fdpass::recv_fds(sock).map_err(SandboxError::SpawnFailed)? else {
            return Err(lost("the child sent no FUSE area"));
        };
        let [dev, source]: [OwnedFd; 2] = fds
            .try_into()
            .map_err(|_| lost("a FUSE area needs two descriptors"))?;
        let root = source.try_clone().map_err(SandboxError::SpawnFailed)?;
        let area_policy = shared
            .as_ref()
            .map(|(grants, context)| linux_fuse::AreaPolicy {
                area: path.clone(),
                grants: Arc::clone(grants),
                private_above: crate::linux::private_roots()
                    .into_iter()
                    .filter(|p| path.starts_with(p) && path != *p)
                    .collect(),
                shared: Arc::clone(context),
            });
        let server = linux_fuse::serve(dev, root, area_policy)
            .map_err(|e| SandboxError::SpawnFailed(std::io::Error::other(e.to_string())))?;
        areas.push(FuseArea {
            path,
            source,
            _server: server,
        });
    }
    if let Some((grants, context)) = &shared {
        start_grafts(&areas, grants, context);
    }
    Ok(areas)
}

/// The holes `holes` (absolute paths) relative to the width `width`, or
/// `None` when a hole is not below the width.
pub(crate) fn relative_holes(width: &Path, holes: &[PathBuf]) -> Option<Vec<PathBuf>> {
    holes
        .iter()
        .map(|h| h.strip_prefix(width).ok().map(Path::to_path_buf))
        .collect()
}

/// The holes of a graft that can write: each hole goes up to its first
/// component, so each hole is a mount point directly in the graft. A
/// rename of a mount point fails with `EBUSY`. A deeper hole would sit in
/// a real directory of the graft, and the program could rename that
/// directory: the hole moves with it, and the program could then make the
/// sensitive path again in the real tree, with no question. In a read-only
/// graft each rename fails, so a deeper hole is safe there.
pub(crate) fn writable_holes(holes: &[PathBuf]) -> Vec<PathBuf> {
    let mut tops: Vec<PathBuf> = holes
        .iter()
        .map(|h| {
            // An empty hole stays empty, and the check of the paths refuses it.
            h.components()
                .next()
                .map_or_else(|| h.clone(), |c| PathBuf::from(c.as_os_str()))
        })
        .collect();
    tops.sort();
    tops.dedup();
    tops
}

/// The maximum number of child grafts of one width. Each graft
/// is a mount in the session; above the limit, FUSE serves the other
/// children.
pub(crate) const MAX_CHILD_GRAFTS: usize = 64;

/// The maximum number of children of one width that get a plan. Each plan
/// asks the decider and looks at the guard list on the disk, and at the
/// start the program waits for the grafts.
pub(crate) const MAX_CHILD_PLANS: usize = 256;

/// The grafts that give the width `base` for an access of the kind `kind`:
/// pairs of a directory and its holes, relative to the directory. The
/// width itself when the decider agrees
/// ([`crate::AccessDecider::graft_plan`]). Else each child directory of
/// `base` that the decider lets a graft give alone, in the order of the
/// names, and at most [`MAX_CHILD_GRAFTS`] from the first
/// [`MAX_CHILD_PLANS`] children. The width itself then stays
/// with FUSE, so a new name directly in it still asks, and a file of pent
/// in it stays hidden.
pub(crate) fn graft_plans(
    decider: &dyn crate::AccessDecider,
    kind: pent_rules::FileKind,
    base: &Path,
) -> Vec<(PathBuf, Vec<PathBuf>)> {
    let plan = |dir: &Path| {
        let width = pent_rules::RulePath::new(dir).ok()?;
        let target = pent_rules::Target::File {
            kind,
            width: pent_rules::PathWidth::Subtree(width),
        };
        decider
            .graft_plan(&target)
            .and_then(|holes| relative_holes(dir, &holes))
            .map(|holes| (dir.to_path_buf(), holes))
    };
    if let Some(whole) = plan(base) {
        return vec![whole];
    }
    let Ok(entries) = std::fs::read_dir(base) else {
        return Vec::new();
    };
    // A link is no child: a graft never follows a link.
    let mut children: Vec<PathBuf> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path())
        .collect();
    children.sort();
    children
        .iter()
        .take(MAX_CHILD_PLANS)
        .filter_map(|child| plan(child))
        .take(MAX_CHILD_GRAFTS)
        .collect()
}

/// The access of a graft that the Landlock rights `rights` of a grant
/// give, or `None` when a graft would give more: a graft needs the right to
/// read files and to list.
fn access_of_rights(rights: u64) -> Option<GraftAccess> {
    use crate::linux_landlock::access;
    if rights & access::READ != access::READ {
        return None;
    }
    let write = rights & access::WRITE_FILE != 0;
    let exec = rights & access::EXECUTE != 0;
    Some(match (write, exec) {
        (false, false) => GraftAccess::Read,
        (false, true) => GraftAccess::ReadExec,
        (true, false) => GraftAccess::Write,
        (true, true) => GraftAccess::WriteExec,
    })
}

/// The kind of a rule that a graft of `access` stands for.
const fn kind_of_access(access: GraftAccess) -> pent_rules::FileKind {
    match access {
        GraftAccess::Read => pent_rules::FileKind::Read,
        GraftAccess::ReadExec => pent_rules::FileKind::Exec,
        GraftAccess::Write | GraftAccess::WriteExec => pent_rules::FileKind::Write,
    }
}

/// Graft each grant that a graft can hold, before the program starts: a
/// directory in an area, with the right to read files and to list. The
/// decider must agree ([`crate::AccessDecider::graft_plan`]): a file of pent
/// or a deny rule inside the width keeps it with FUSE, and each sensitive
/// place inside it becomes a hole that FUSE keeps serving. When no graft of
/// the width is safe, its safe children become grafts ([`graft_plans`]).
/// Without a decider there is no graft. A grant inside a graft that
/// gives it already needs no graft of its own. A failed graft only means
/// that FUSE serves the width.
fn start_grafts(
    areas: &[FuseArea],
    grants: &crate::linux::AccessPolicy,
    context: &linux_fuse::FileContext,
) {
    let Some(decider) = &context.decider else {
        return;
    };
    // The rights of each path: Landlock joins the rules of one path.
    let mut by_path: std::collections::BTreeMap<PathBuf, u64> = std::collections::BTreeMap::new();
    for (path, rights) in grants.rules() {
        *by_path.entry(path.clone()).or_default() |= *rights;
    }
    let mut done: Vec<(PathBuf, GraftAccess)> = Vec::new();
    for (path, rights) in by_path {
        let Some(area) = areas.iter().find(|a| path.starts_with(&a.path)) else {
            continue;
        };
        let Some(access) = access_of_rights(rights) else {
            continue;
        };
        if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        if done
            .iter()
            .any(|(p, a)| path.starts_with(p) && a.covers(access))
        {
            continue;
        }
        for (dir, holes) in graft_plans(decider.as_ref(), kind_of_access(access), &path) {
            let Ok(rel) = dir.strip_prefix(&area.path) else {
                continue;
            };
            match context
                .grafter
                .graft(area.source.as_fd(), &area.path, rel, &holes, access)
            {
                Ok(()) => done.push((dir, access)),
                Err(e) => tracing::debug!("no graft of {}: {e}", dir.display()),
            }
        }
    }
}

impl FileAreasChild {
    /// Cover each area with FUSE and send its descriptors to pent, then do
    /// the first `GETATTR` of each root. Runs in the `pre_exec` hook, in
    /// the user namespace and the mount namespace of the session.
    /// Async-signal-safe.
    ///
    /// # Errors
    /// Returns the OS error of the first step that fails.
    pub(crate) fn mount_all(&self) -> std::io::Result<()> {
        // SAFETY: getuid/getgid have no preconditions.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let dir = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // The `/proc` of the child first: pent reads the name of the
        // process of a request there.
        // SAFETY: a static NUL-terminated path.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let proc_dir = unsafe { libc::open(c"/proc".as_ptr(), dir) };
        if proc_dir < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: the socket and the descriptor are open.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let sent = unsafe { linux_fdpass::send_fds(self.fuse_sock, &[proc_dir]) };
        close(proc_dir);
        sent?;
        for area in &self.areas {
            // SAFETY: `area` is NUL-terminated.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let source = unsafe { libc::open(area.as_ptr(), dir) };
            if source < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: `area` names a directory (the open above).
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let dev = match unsafe { linux_fuse::mount_fuse(area, uid, gid) } {
                Ok(dev) => dev,
                Err(e) => {
                    close(source);
                    return Err(e);
                }
            };
            // SAFETY: the socket and the two descriptors are open.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let sent = unsafe { linux_fdpass::send_fds(self.fuse_sock, &[dev, source]) };
            close(dev);
            close(source);
            sent?;
        }
        for area in &self.areas {
            // The first `GETATTR` of the root (FU-8). Pent serves it in the
            // thread of `FileAreasSetup`.
            // SAFETY: all zero bytes is a valid `stat`.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let mut st = unsafe { std::mem::zeroed::<libc::stat>() };
            // SAFETY: `area` is NUL-terminated, and `st` is writable.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            if unsafe { libc::stat(area.as_ptr(), &raw mut st) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        // Pent grafts the grants now, and then it sends one byte. The end of
        // the socket also lets the program start: FUSE serves each width.
        let mut go = [0u8; 1];
        // SAFETY: the socket is open; `go` has one writable byte.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let _ = unsafe { linux_fdpass::read_message(self.fuse_sock, &mut go) };
        close(self.fuse_sock);
        Ok(())
    }
}

/// Close `fd`. Async-signal-safe.
fn close(fd: RawFd) {
    // SAFETY: the caller owns `fd`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::close(fd) };
}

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

/// Open `rel` below `dir` with `O_PATH`, with no symbolic link and no step
/// out of `dir`. Async-signal-safe.
fn open_beneath(dir: RawFd, rel: &[u8]) -> Result<RawFd, i32> {
    open_resolved(
        dir,
        rel,
        libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS,
    )
}

/// Open the absolute path `area` with `O_PATH`, with no symbolic link.
/// Async-signal-safe.
fn open_area(area: &[u8]) -> Result<RawFd, i32> {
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

/// Put the FUSE node of `hole` back over its place in the detached `tree`:
/// clone the FUSE subtree at `rel/hole` below `root` (the graft is not
/// mounted yet, so the path still reaches FUSE), and move the clone onto
/// `hole` inside the tree. Async-signal-safe.
fn attach_hole(root: RawFd, rel: &[u8], hole: &[u8], tree: RawFd) -> Result<(), i32> {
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
fn clone_tree(src: RawFd, access: GraftAccess) -> Result<RawFd, i32> {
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
fn move_mount(tree: RawFd, dst: RawFd) -> Result<(), i32> {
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

#[cfg(test)]
mod tests;
