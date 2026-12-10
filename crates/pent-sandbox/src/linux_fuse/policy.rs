//! The policy of an area: the Landlock rights that each operation needs,
//! and the check of an access against the grants and the decider.

use fuser::{Errno, INodeNo};
use std::ffi::OsStr;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::sys::lock;
use super::{Caller, Tree};

/// The policy of one area: the Landlock rights that the grants of the
/// sandbox give at each path.
pub(crate) struct AreaPolicy {
    /// The path of the area: the root of the tree has this path.
    pub(crate) area: PathBuf,
    /// The grants, with the same rules as the Landlock ruleset, without
    /// the rule on the FUSE root.
    pub(crate) grants: Arc<crate::linux::AccessPolicy>,
    /// The private directories above the area. Their rules (all rights on
    /// an empty tmpfs) do not reach into an area that pent binds back
    /// below them.
    pub(crate) private_above: Vec<PathBuf>,
    /// What the areas of one sandbox share: the decider, the events and
    /// the `/proc` of the child.
    pub(crate) shared: Arc<FileContext>,
}

/// What the areas of one sandbox share.
pub(crate) struct FileContext {
    /// The decider of an access that the grants do not give, or `None` to
    /// refuse such an access with `EACCES`.
    pub(crate) decider: Option<Arc<dyn crate::AccessDecider>>,
    /// The channel of the events of the run, or `None`.
    pub(crate) events: Option<std::sync::mpsc::Sender<pent_rules::WatchEvent>>,
    /// An `O_PATH` descriptor of the `/proc` of the child: the PID of a
    /// request is in the PID namespace of the child.
    pub(crate) proc_dir: Option<Arc<OwnedFd>>,
    /// The channel to the graft helper, for the graft of an answer.
    pub(crate) grafter: Arc<crate::linux_graft::Grafter>,
    /// The widths that an answer grafted, so that no width gets two
    /// grafts.
    pub(crate) grafted: Mutex<std::collections::HashSet<PathBuf>>,
}

impl FileContext {
    /// The process of a request, for a question and its event.
    fn process(&self, caller: Caller) -> pent_rules::ProcessInfo {
        let name = self
            .proc_dir
            .as_ref()
            .and_then(|dir| crate::linux_procfacts::read_comm(dir.as_fd(), caller.0))
            .unwrap_or_default();
        pent_rules::ProcessInfo {
            pid: caller.0,
            name,
        }
    }

    /// The caller of a question: the process of a request, which the
    /// decider can read in the `/proc` of the child.
    fn question_caller(&self, process: &pent_rules::ProcessInfo) -> crate::Caller {
        match &self.proc_dir {
            Some(dir) => crate::Caller::in_proc(
                process.name.clone(),
                crate::linux_procfacts::ProcRoot::Child(Arc::clone(dir)),
                process.pid,
            ),
            None => crate::Caller::named(process.name.clone()),
        }
    }
}

/// How often a worker checks the caller while its question waits.
const CALLER_CHECK: std::time::Duration = std::time::Duration::from_millis(100);

/// The most decision threads that run at one time. The pool of a tree has
/// at most 1024 workers, and pentd keeps at most 1024 open questions of a
/// run. A decision thread of a caller that ended stays until the deadline
/// of its question, so the count needs its own limit. Above it, a request
/// waits for its decision in the worker, with no check of the caller.
const MAX_DECISION_THREADS: usize = 1024;

/// The decision threads that run now.
static DECISION_THREADS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A place of [`DECISION_THREADS`]. The drop gives it back.
struct DecisionSlot;

impl DecisionSlot {
    /// Take a place, or `None` when each place is taken.
    fn take() -> Option<Self> {
        use std::sync::atomic::Ordering;
        DECISION_THREADS
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_DECISION_THREADS).then(|| n.saturating_add(1))
            })
            .ok()
            .map(|_| Self)
    }
}

impl Drop for DecisionSlot {
    fn drop(&mut self) {
        DECISION_THREADS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

impl FileContext {
    /// Decide `request` of `process` as [`crate::AccessDecider::decide_target`]
    /// does, but stop when the caller ends. `None` when it ends first.
    ///
    /// The kernel waits for the reply to a FUSE request that the server has
    /// read, also when a signal killed the caller, and `fuser` answers no
    /// interrupt. Without this check, a killed program waits until the
    /// deadline of its question (`FILE_DEADLINE`, 120 s). A question runs
    /// in its own thread, and the worker checks the caller every
    /// [`CALLER_CHECK`]. A decision that a rule, a flag or an answer knows
    /// needs no thread. Neither does a caller that pent cannot check: no
    /// `/proc` of the child, or the PID 0, which the kernel gives to a
    /// process outside the PID namespace of the child.
    fn decide_while_alive(
        &self,
        decider: &Arc<dyn crate::AccessDecider>,
        process: &pent_rules::ProcessInfo,
        request: pent_rules::Request,
    ) -> Option<(pent_rules::Decision, Option<pent_rules::Target>)> {
        let caller = self.question_caller(process);
        let here = |caller: &crate::Caller, request| {
            Some(decider.decide_target(caller, request, pent_rules::FILE_DEADLINE))
        };
        let dir = match &self.proc_dir {
            Some(dir) if process.pid != 0 && decider.known(&request).is_none() => dir,
            _ => return here(&caller, request),
        };
        let Some(slot) = DecisionSlot::take() else {
            return here(&caller, request);
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let (theirs, their_caller, their_request) =
            (Arc::clone(decider), caller.clone(), request.clone());
        let started = std::thread::Builder::new()
            .name("pent-fuse-ask".to_string())
            .spawn(move || {
                let _slot = slot;
                let decision =
                    theirs.decide_target(&their_caller, their_request, pent_rules::FILE_DEADLINE);
                // The worker stops to wait when the caller ends; then
                // nobody reads the decision.
                let _ = tx.send(decision);
            });
        if started.is_err() {
            // No thread: decide here, with no check of the caller. The
            // closure, and the slot with it, is gone.
            return here(&caller, request);
        }
        loop {
            match rx.recv_timeout(CALLER_CHECK) {
                Ok(decision) => return Some(decision),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if crate::linux_procfacts::task_ends(dir.as_fd(), process.pid) {
                        return None;
                    }
                }
                // The thread of the decision panicked: refuse.
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Some((pent_rules::Decision::Deny, None));
                }
            }
        }
    }
}

/// The kind of file access that the Landlock rights `needed` stand for.
pub(super) fn file_kind_of(needed: u64) -> pent_rules::FileKind {
    use crate::linux_landlock::access;
    use pent_rules::FileKind;
    if needed & access::EXECUTE != 0 {
        FileKind::Exec
    } else if needed & !(access::READ_FILE | access::READ_DIR) != 0 {
        FileKind::Write
    } else if needed & access::READ_FILE != 0 {
        FileKind::Read
    } else {
        FileKind::List
    }
}

/// The flag of an open for `execve(2)` (`__FMODE_EXEC`): the kernel puts it
/// in the flags of the `OPEN` request.
const OPEN_FOR_EXEC: libc::c_int = 0x20;

/// The Landlock rights that an open with `flags` needs.
pub(super) fn open_rights(flags: libc::c_int) -> u64 {
    use crate::linux_landlock::access;
    if flags & OPEN_FOR_EXEC != 0 {
        return access::EXECUTE;
    }
    let mut rights = match flags & libc::O_ACCMODE {
        libc::O_WRONLY => access::WRITE_FILE,
        libc::O_RDWR => access::READ_FILE | access::WRITE_FILE,
        _ => access::READ_FILE,
    };
    if flags & libc::O_TRUNC != 0 {
        rights |= access::TRUNCATE;
    }
    rights
}

/// The Landlock rights that a new entry and a removed entry of the type of
/// `mode` need on their directory.
pub(super) fn entry_rights(mode: u32) -> (u64, u64) {
    use crate::linux_landlock::access;
    match mode & libc::S_IFMT {
        libc::S_IFDIR => (access::MAKE_DIR, access::REMOVE_DIR),
        libc::S_IFLNK => (access::MAKE_SYM, access::REMOVE_FILE),
        libc::S_IFIFO => (access::MAKE_FIFO, access::REMOVE_FILE),
        libc::S_IFSOCK => (access::MAKE_SOCK, access::REMOVE_FILE),
        libc::S_IFCHR => (access::MAKE_CHAR, access::REMOVE_FILE),
        libc::S_IFBLK => (access::MAKE_BLOCK, access::REMOVE_FILE),
        _ => (access::MAKE_REG, access::REMOVE_FILE),
    }
}

impl Tree {
    /// Decide the operation `op`, which needs the Landlock rights
    /// `needed`, of `caller` on the node `ino`, or on its entry `child`.
    /// Without a policy each access passes.
    ///
    /// The order: the pent class gives `ENOENT`; then the grants; then the
    /// target of a temporary sibling; then the decider, which asks when no
    /// rule, flag or answer knows the access. A deny or the deadline gives
    /// `EACCES`.
    pub(super) fn require(
        &self,
        caller: Caller,
        ino: INodeNo,
        child: Option<&OsStr>,
        needed: u64,
        op: pent_rules::FsOp,
    ) -> Result<(), Errno> {
        let Some(policy) = &self.policy else {
            return Ok(());
        };
        let mut path = self.path(ino)?;
        if let Some(child) = child {
            path.push(child);
        }
        if self.hidden(&path) {
            return Err(Errno::ENOENT);
        }
        let grants =
            |p: &Path| policy.grants.rights_in_area(p, &policy.private_above) & needed == needed;
        if grants(&path) {
            return Ok(());
        }
        // A temporary sibling gets the answer of its target. Only a name
        // that the program makes in this run becomes one, so a file of the
        // host never takes the answer of another name. A sibling whose own
        // path is not in the normal class (a name of the guard list, such
        // as `evil.pth`) never takes the answer of its target (SEC-2).
        let normal = || {
            policy
                .shared
                .decider
                .as_ref()
                .is_some_and(|d| d.normal_write(&path))
        };
        let known = lock(&self.stand_ins)
            .get(&path)
            .cloned()
            .filter(|_| normal());
        let new = match (&known, op, child) {
            (None, pent_rules::FsOp::Create, Some(name)) if normal() => {
                self.sibling_target(ino, name)
            }
            _ => None,
        };
        let subject = known
            .clone()
            .or_else(|| new.clone())
            .unwrap_or_else(|| path.clone());
        if subject != path {
            if self.hidden(&subject) {
                return Err(Errno::EACCES);
            }
            if grants(&subject) {
                self.keep_stand_in(&path, new);
                return Ok(());
            }
        }
        let Some(decider) = &policy.shared.decider else {
            return Err(Errno::EACCES);
        };
        let Ok(rule_path) = pent_rules::RulePath::new(subject.clone()) else {
            return Err(Errno::EACCES);
        };
        let request = pent_rules::Request::File {
            kind: file_kind_of(needed),
            path: rule_path,
        };
        let process = policy.shared.process(caller);
        // The decider knows a rule, a flag or an answer first, and asks only
        // when none decides. The target of an allow becomes a graft, also
        // for a rule that the static grants could not hold (a sensitive
        // place inside it gives the graft its holes).
        let Some((decision, target)) = policy.shared.decide_while_alive(decider, &process, request)
        else {
            // The caller ends: a signal killed it, or it is gone. The
            // question stays open, as at a deadline.
            return Err(Errno::EINTR);
        };
        if let Some(events) = &policy.shared.events {
            // The run can be at its end; then nobody reads the event.
            let _ = events.send(pent_rules::WatchEvent::Fs {
                op,
                path: subject,
                process,
                outcome: match decision {
                    pent_rules::Decision::Allow => pent_rules::Outcome::Allowed,
                    pent_rules::Decision::Deny => pent_rules::Outcome::Denied,
                },
            });
        }
        match decision {
            pent_rules::Decision::Allow => {
                self.keep_stand_in(&path, new);
                if let Some(target) = target {
                    self.graft_answer(policy, &target);
                }
                Ok(())
            }
            pent_rules::Decision::Deny => Err(Errno::EACCES),
        }
    }

    /// Graft the width of an answer in a new thread, when the decider lets
    /// a graft give it, or else its safe children
    /// ([`crate::linux_graft::graft_plans`]). This access goes through FUSE;
    /// the later ones go to the graft. A graft must not wait in the thread
    /// of a request: the kernel can hold the lock of a directory that the
    /// graft must look up. The plan runs in the new thread too, because it
    /// can list the width.
    fn graft_answer(&self, policy: &AreaPolicy, target: &pent_rules::Target) {
        let pent_rules::Target::File {
            kind,
            width: pent_rules::PathWidth::Subtree(base),
        } = target
        else {
            return;
        };
        let Some(access) = crate::linux_graft::GraftAccess::of_kind(*kind) else {
            return;
        };
        let base = base.as_path();
        if !base.starts_with(&policy.area) {
            return;
        }
        let Some(decider) = policy.shared.decider.clone() else {
            return;
        };
        if !std::fs::symlink_metadata(base).is_ok_and(|m| m.is_dir()) {
            return;
        }
        if !lock(&policy.shared.grafted).insert(base.to_path_buf()) {
            return;
        }
        let Ok(root) = self
            .fd(INodeNo::ROOT)
            .and_then(|fd| fd.try_clone().map_err(Errno::from))
        else {
            return;
        };
        let grafter = Arc::clone(&policy.shared.grafter);
        let (area, base, kind) = (policy.area.clone(), base.to_path_buf(), *kind);
        let spawned = std::thread::Builder::new()
            .name("pent-fuse-graft".to_string())
            .spawn(move || {
                for (dir, holes) in crate::linux_graft::graft_plans(decider.as_ref(), kind, &base) {
                    let Ok(rel) = dir.strip_prefix(&area) else {
                        continue;
                    };
                    if let Err(e) = grafter.graft(root.as_fd(), &area, rel, &holes, access) {
                        tracing::debug!("no graft of {}: {e}", dir.display());
                    }
                }
            });
        // Without the thread FUSE serves the width; that is still correct.
        drop(spawned);
    }

    /// Return true if `path` is in the pent class.
    pub(super) fn hidden(&self, path: &Path) -> bool {
        self.policy
            .as_ref()
            .and_then(|p| p.shared.decider.as_ref())
            .is_some_and(|d| d.hidden(path))
    }
}
