//! The private temporary and runtime directories of the child: the tmpfs
//! over each one, and the paths that pent binds back into them.

use super::base::SYSTEM_PATHS;
use super::binds::{BindAccess, BindKind, OnFailure, PrivateBind, PrivateMount};
use super::mounts::to_cstring;
use crate::SandboxConfig;
use std::ffi::{CStr, CString};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicI32;

/// A directory that an empty tmpfs covers in the mount namespace of the
/// child.
pub(super) struct PrivateDir {
    /// The directory of the host.
    pub(super) path: &'static str,
    /// The mount data of the tmpfs.
    ///
    /// The data has no `size=`, so the tmpfs takes the kernel default of
    /// half of the memory. A build writes large temporary files, and a
    /// smaller limit breaks it.
    pub(super) data: &'static CStr,
}

/// The directories that pent replaces with an empty tmpfs in the mount
/// namespace of the child.
///
/// `/tmp` and `/var/tmp` hold the temporary files of the programs of the
/// user; `/dev/shm` holds their shared memory and their POSIX semaphores;
/// `/run` holds their control sockets. The child must see none of them.
/// Each tmpfs is `nosuid` and `nodev`. `/tmp`, `/var/tmp` and `/dev/shm`
/// keep the mode `1777` of a temporary directory; `/run` keeps `0755`.
///
/// A path that is a symbolic link is skipped: `/var/run` points to `/run` on
/// most systems, and the tmpfs on `/run` covers it.
pub(super) const PRIVATE_DIRS: &[PrivateDir] = &[
    PrivateDir {
        path: "/tmp",
        data: c"mode=1777",
    },
    PrivateDir {
        path: "/var/tmp",
        data: c"mode=1777",
    },
    PrivateDir {
        path: "/dev/shm",
        data: c"mode=1777",
    },
    PrivateDir {
        path: "/run",
        data: c"mode=0755",
    },
    PrivateDir {
        path: "/var/run",
        data: c"mode=0755",
    },
];

/// The paths of the private directories of the child, for the supervisor
/// of the Unix sockets (see [`crate::linux_unixconn::private_socket`]).
pub(crate) fn private_dir_paths() -> impl Iterator<Item = &'static str> {
    PRIVATE_DIRS.iter().map(|d| d.path)
}

/// The paths under a private directory that pent always binds back when they
/// exist. NixOS keeps the system profile, the setuid wrappers and the
/// graphics drivers under `/run`, and no program starts without them.
pub(super) const PRIVATE_KEEP: &[&str] = &[
    "/run/current-system",
    "/run/booted-system",
    "/run/wrappers/bin",
    "/run/opengl-driver",
    "/run/opengl-driver-32",
];

/// The private directories as written and in their canonical form.
pub(crate) fn private_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = PRIVATE_DIRS.iter().map(|d| PathBuf::from(d.path)).collect();
    let real: Vec<PathBuf> = roots
        .iter()
        .filter_map(|p| std::fs::canonicalize(p).ok())
        .collect();
    roots.extend(real);
    roots
}

/// Return the paths that pent binds back into a private tmpfs.
///
/// The list holds each path that the configuration names itself: the read,
/// the execute and the read-write paths, each mount, the workspace (only
/// with `pent run -w`) and the working directory.
///
/// The traversal paths are **not** in the list. The CLI puts each parent
/// directory of a rule in the traversal list, so that the program can
/// resolve the path. A bind of such a parent brings the whole subtree of the
/// host back into the tmpfs, with each socket of the host in it (finding
/// NET-3 in `docs/security/network.md`). The plan makes the directories
/// above a bind inside the tmpfs instead (see [`mount_point_parents`]).
fn bind_back_paths(config: &SandboxConfig) -> Vec<PathBuf> {
    let (_traversal, read, execute, rw) = config.paths.expand_paths();
    let mut v: Vec<PathBuf> = read
        .into_iter()
        .chain(execute)
        .chain(rw)
        .map(|(p, _)| p)
        .collect();
    v.extend(config.mounts.iter().map(|m| m.path.clone()));
    // The Unix socket list is not here. A socket below a private
    // directory stays hidden, and the supervisor connects to it from the
    // host, where the tmpfs of the child does not apply.
    v.extend(config.workspace.iter().cloned());
    v.push(config.cwd.clone());
    v
}

/// The plan for the private temporary and runtime directories of the child.
#[derive(Debug, Default)]
pub(super) struct PrivatePlan {
    /// The tmpfs mounts that cover the directories of the host.
    pub(super) mounts: Vec<PrivateMount>,
    /// The mounts that restore what the session needs inside them.
    pub(super) binds: Vec<PrivateBind>,
    /// The directories that the tmpfs mounts cover.
    pub(super) covered: Vec<PathBuf>,
    /// The paths that stay reachable inside the covered directories.
    pub(super) visible: Vec<PathBuf>,
}

impl PrivatePlan {
    /// Return true when a tmpfs of the plan hides `path`.
    pub(super) fn hides(&self, path: &Path) -> bool {
        self.covered.iter().any(|c| path.starts_with(c))
            && !self.visible.iter().any(|v| path.starts_with(v))
    }
}

/// Return the directories to make before the mount point `target`, from the
/// outermost to the innermost. The list stops below `root`: the tmpfs itself
/// gives the root.
pub(super) fn mount_point_parents(target: &Path, root: &Path) -> Vec<CString> {
    let mut chain: Vec<&Path> = target
        .ancestors()
        .skip(1)
        .take_while(|p| *p != root)
        .collect();
    chain.reverse();
    chain.iter().filter_map(|p| to_cstring(p)).collect()
}

/// Plan the private temporary and runtime directories of the child.
///
/// Each directory of [`PRIVATE_DIRS`] gets an empty tmpfs. Pent binds back
/// only the paths that the session needs: the workspace, the data directory,
/// the working directory, each configured path and mount, each directory of
/// `PATH` inside a system path, the system paths, and `extra` (the FUSE
/// areas).
///
/// Pent binds the path that the configuration names, not a parent of it: a
/// file over a file and a directory over a directory. The directories above
/// the bind come from [`mount_point_parents`] and stay inside the tmpfs, so
/// a rule for one path below `/run` or `/tmp` does not bring the siblings of
/// the host back (see [`bind_back_paths`]).
///
/// `TMPDIR` and `XDG_RUNTIME_DIR` get an empty directory inside the tmpfs
/// when they point into a covered directory, so that a program that reads
/// them still finds a place to write. A `TMPDIR` outside the covered
/// directories stays as it is.
pub(super) fn plan_private_dirs(
    config: &SandboxConfig,
    path_dirs: &[PathBuf],
    extra: &[PathBuf],
    uid: libc::uid_t,
) -> PrivatePlan {
    let mut plan = PrivatePlan::default();
    cover_private_dirs(&mut plan);
    if plan.covered.is_empty() {
        return plan;
    }

    let mut keep: Vec<PathBuf> = bind_back_paths(config);
    keep.extend(path_dirs.iter().cloned());
    keep.extend(SYSTEM_PATHS.iter().chain(PRIVATE_KEEP).map(PathBuf::from));
    keep.extend(extra.iter().cloned());
    keep.retain(|p| {
        plan.covered
            .iter()
            .any(|c| p.starts_with(c) && p.as_path() != c.as_path())
    });
    keep.sort();
    keep.dedup();
    bind_back_outermost(&mut plan, &keep);
    add_empty_dirs(&mut plan, config, uid);
    plan
}

/// Cover each directory of [`PRIVATE_DIRS`] with a tmpfs in `plan`. A
/// symbolic link and a directory below a covered one get no tmpfs.
fn cover_private_dirs(plan: &mut PrivatePlan) {
    for dir in PRIVATE_DIRS {
        let path = Path::new(dir.path);
        let Ok(real) = std::fs::canonicalize(path) else {
            continue;
        };
        // A symbolic link (`/var/run` points to `/run`): the target of the
        // link gets its own tmpfs.
        if real != path || !real.is_dir() {
            continue;
        }
        if plan.covered.iter().any(|c| real.starts_with(c)) {
            continue;
        }
        let Some(target) = to_cstring(&real) else {
            continue;
        };
        plan.covered.push(real);
        plan.mounts.push(PrivateMount {
            target,
            data: dir.data,
        });
    }
}

/// Bind back each path of `keep` that no other path of `keep` holds.
fn bind_back_outermost(plan: &mut PrivatePlan, keep: &[PathBuf]) {
    // One recursive bind carries a whole subtree, so pent binds only the
    // outermost path of each subtree.
    let outermost: Vec<PathBuf> = keep
        .iter()
        .filter(|p| !keep.iter().any(|q| q != *p && p.starts_with(q)))
        .cloned()
        .collect();
    for path in outermost {
        let Some(root) = plan.covered.iter().find(|c| path.starts_with(c)) else {
            continue;
        };
        let parents = mount_point_parents(&path, root);
        let kind = match std::fs::metadata(&path) {
            Ok(meta) if meta.is_dir() => BindKind::Directory,
            Ok(_) => BindKind::File,
            // The path does not exist yet. The program makes it itself, so
            // pent only makes the directories above it.
            Err(_) => BindKind::ParentsOnly,
        };
        let Some(target) = to_cstring(&path) else {
            continue;
        };
        if kind != BindKind::ParentsOnly {
            plan.visible.push(path);
        }
        plan.binds.push(PrivateBind {
            source: target.clone(),
            source_fd: AtomicI32::new(-1),
            target,
            parents,
            kind,
            access: BindAccess::ReadWrite,
            on_failure: OnFailure::Stop,
            forced_mode: None,
        });
    }
}

/// Make an empty directory for the runtime directory of `uid`, for
/// `XDG_RUNTIME_DIR` and for `TMPDIR`, when a tmpfs of `plan` hides it.
fn add_empty_dirs(plan: &mut PrivatePlan, config: &SandboxConfig, uid: libc::uid_t) {
    let mut empty: Vec<PathBuf> = vec![PathBuf::from(format!("/run/user/{uid}"))];
    empty.extend(
        ["XDG_RUNTIME_DIR", "TMPDIR"]
            .iter()
            .filter_map(|k| config.env.get(*k))
            .map(PathBuf::from),
    );
    for path in empty {
        let Some(root) = plan
            .covered
            .iter()
            .find(|c| path.starts_with(c) && path.as_path() != c.as_path())
        else {
            continue;
        };
        // A path that a bind already restores needs no empty directory.
        if !plan.hides(&path) {
            continue;
        }
        if plan
            .binds
            .iter()
            .any(|b| b.target.as_bytes() == path.as_os_str().as_encoded_bytes())
        {
            continue;
        }
        let Some(target) = to_cstring(&path) else {
            continue;
        };
        plan.binds.push(PrivateBind {
            source: target.clone(),
            source_fd: AtomicI32::new(-1),
            target,
            parents: mount_point_parents(&path, root),
            kind: BindKind::EmptyDirectory(0o700),
            access: BindAccess::ReadWrite,
            on_failure: OnFailure::Stop,
            forced_mode: None,
        });
    }
}
