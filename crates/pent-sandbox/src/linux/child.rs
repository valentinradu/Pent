//! The `pre_exec` hook: the steps of the child between `fork` and `exec`,
//! on data that the parent prepared.

use super::mounts::MountPlan;
use super::namespaces::{
    bring_up_loopback, enter_nested_userns, prepare_caps_for_userns, setup_userns_mappings,
};
use super::orphans::Orphans;
use super::pid_namespace::fork_pid_namespace;
use super::raw::{cloexec_inherited_fds, last_err};
use super::stub::fork_stub;
use crate::linux_landlock::PreparedRuleset;
use std::ffi::CString;

/// Everything that the `pre_exec` hook needs, prepared before `fork`.
pub(super) struct ChildPlan {
    pub(super) parent_pid: libc::pid_t,
    pub(super) unshare_flags: libc::c_int,
    pub(super) uid_map: Vec<u8>,
    pub(super) gid_map: Vec<u8>,
    /// `ProxyOnly`: make the proxy listeners and send them to the parent.
    pub(super) proxy_sockets: Option<crate::linux_proxynet::ProxySocketsChild>,
    pub(super) mounts: MountPlan,
    pub(super) cwd: Option<CString>,
    pub(super) bring_up_lo: bool,
    /// Set `PR_SET_NO_NEW_PRIVS` and install the TIOCSTI filter.
    pub(super) no_new_privs: bool,
    /// `None` when enforcement is off (`--no-sandbox`).
    pub(super) ruleset: Option<PreparedRuleset>,
    /// The seccomp supervisor: the control of the Unix sockets and of the
    /// loopback.
    pub(super) recorder: Option<crate::linux_watch::RecorderChild>,
    /// The FUSE areas and the socket of the graft helper.
    pub(super) files: Option<crate::linux_graft::FileAreasChild>,
    /// What the sandbox does with an orphan of the command.
    pub(super) orphans: Orphans,
}

impl ChildPlan {
    /// The body of the `pre_exec` hook.
    ///
    /// Order matters:
    /// 1. Parent-death signal and close-on-exec for inherited fds.
    /// 2. All namespace work while `/proc/self` is still writable: unshare,
    ///    UID/GID maps, private mounts, loopback, and the proxy
    ///    listeners (the child still has all capabilities in its user
    ///    namespace).
    /// 3. `PR_SET_NO_NEW_PRIVS`, the seccomp filter and Landlock.
    /// 4. The seccomp filter of the supervisor as the last step: after it,
    ///    the supervisor in the parent must answer each trapped system call.
    pub(super) fn run(&self) -> std::io::Result<()> {
        // SAFETY: prctl with integer arguments only. PDEATHSIG fires when the
        // *thread* that forked exits, so `spawn_sandboxed` must run on a
        // thread that lives as long as the child (see its documentation).
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0 {
            return Err(last_err(b"pent: prctl(PR_SET_PDEATHSIG) failed\n"));
        }
        // The parent can exit before the prctl call; then no signal comes.
        // SAFETY: getppid has no preconditions.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { libc::getppid() } != self.parent_pid {
            return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
        }
        cloexec_inherited_fds();

        let grafts = self.files.as_ref().map(|f| f.ctl);
        let pid_namespace = self.unshare_flags & libc::CLONE_NEWPID != 0;
        if self.orphans == Orphans::End && !pid_namespace && grafts.is_none() {
            // The stub forks before the `unshare`, so it stays in the user
            // namespace of pent. The command has no nested user namespace
            // here, and the walk up the parents of a question stops at the
            // first process in another user namespace: it must not take the
            // command line of the stub, which is the one of `pent run`.
            // Only the command returns here; see `fork_stub`.
            fork_stub(None)?;
        }
        if self.unshare_flags != 0 {
            if self.unshare_flags & libc::CLONE_NEWUSER != 0 {
                prepare_caps_for_userns()?;
            }
            // SAFETY: unshare(2) with integer flags.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            if unsafe { libc::unshare(self.unshare_flags) } != 0 {
                return Err(last_err(b"pent: unshare failed\n"));
            }
            if self.unshare_flags & libc::CLONE_NEWUSER != 0 {
                setup_userns_mappings(&self.uid_map, &self.gid_map)?;
            }
            if pid_namespace {
                // Only the command returns here; see `fork_pid_namespace`.
                fork_pid_namespace(grafts)?;
            } else if grafts.is_some() {
                // The stub is also the graft helper, so it must be in the
                // namespaces of the session. The command goes into a nested
                // user namespace below it (see `enter_nested_userns`).
                // Only the command returns here; see `fork_stub`.
                fork_stub(grafts)?;
            }
        }

        self.mounts.apply()?;

        if self.bring_up_lo {
            bring_up_loopback()?;
        }
        if let Some(proxy) = self.proxy_sockets {
            // SAFETY: we are in the pre_exec hook, in the new network
            // namespace, and `lo` is up.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { proxy.create_and_send() }
                .map_err(|_| last_err(b"pent: cannot make the proxy listeners\n"))?;
        }
        if let Some(files) = &self.files {
            files
                .mount_all()
                .map_err(|_| last_err(b"pent: cannot cover the FUSE areas\n"))?;
        }

        // Re-chdir after the mounts: std calls chdir() before pre_exec hooks,
        // so the CWD can point to an inode under a new mount. Landlock rules
        // bind to the inodes that the new mounts show. A working directory
        // in a FUSE area must go through FUSE, so this comes after the FUSE
        // mounts.
        if let Some(cwd) = &self.cwd {
            // SAFETY: `cwd` is a NUL-terminated string that the parent prepared.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            if unsafe { libc::chdir(cwd.as_ptr()) } != 0 {
                return Err(last_err(b"pent: chdir to the working directory failed\n"));
            }
        }

        if self.files.is_some() {
            // The last step with the capabilities of the session.
            enter_nested_userns(&self.uid_map, &self.gid_map)?;
        }

        if self.no_new_privs {
            // SAFETY: prctl with integer arguments only.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
                return Err(last_err(b"pent: prctl(PR_SET_NO_NEW_PRIVS) failed\n"));
            }
            // SAFETY: we are in the pre_exec hook and NO_NEW_PRIVS is set.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { crate::linux_landlock::install_tiocsti_filter() }
                .map_err(|_| last_err(b"pent: seccomp filter failed\n"))?;
        }
        if let Some(ruleset) = &self.ruleset {
            // SAFETY: we are in the pre_exec hook and NO_NEW_PRIVS is set;
            // the function uses only raw system calls on prepared data.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { ruleset.apply_in_child() }
                .map_err(|_| last_err(b"pent: Landlock restriction failed\n"))?;
        }
        if let Some(recorder) = &self.recorder {
            // SAFETY: we are in the pre_exec hook and NO_NEW_PRIVS is set;
            // the function uses only raw system calls on prepared data.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { recorder.install_in_child() }
                .map_err(|_| last_err(b"pent: the seccomp recorder failed\n"))?;
        }
        Ok(())
    }
}
