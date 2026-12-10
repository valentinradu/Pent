//! The FUSE areas of a session: the sockets and the receiver thread in
//! pent, and the mounts in the `pre_exec` hook of the child.

use std::ffi::CString;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

#[cfg(test)]
use std::{os::fd::AsFd, path::Path};

#[cfg(test)]
use super::access::GraftAccess;
use super::close;
#[cfg(test)]
use super::grafter::GraftError;
use super::grafter::Grafter;
use super::plan::start_grafts;
use crate::linux_fdpass;
use crate::linux_fuse::{self, FuseServer};
use crate::SandboxError;

/// One area that the FUSE server covers.
pub(crate) struct FuseArea {
    /// The path of the area.
    pub(crate) path: PathBuf,
    /// An `O_PATH` descriptor of the real directory, from the child.
    pub(super) source: OwnedFd,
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
