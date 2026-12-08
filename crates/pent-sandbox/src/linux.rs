//! Linux sandbox implementation using Landlock LSM.
// Items in this private module use `pub` so they are accessible through
// `super::linux::*` within the crate.  The `unreachable_pub` lint is
// suppressed because the lint fires on `pub` items in a private module even
// when those items are accessed crate-internally.
#![allow(unreachable_pub)]
//!
//! Uses Landlock for filesystem access control. Pent requires Landlock ABI v3
//! (Linux 6.2) and uses the highest ABI up to v6 (see `linux_landlock.rs`).
//!
//! # Namespaces
//!
//! With enforcement, the child always creates a user namespace, a mount
//! namespace and a PID namespace (and a network namespace unless the
//! network is `Unrestricted`):
//! - `LocalhostOnly`: new network namespace, the child brings up loopback.
//! - `ProxyOnly`: new network namespace; the child brings up loopback and
//!   makes the proxy listeners in it (see `linux_proxynet.rs`).
//! - `Blocked`: new network namespace with no interfaces.
//! - `Unrestricted`: no network namespace.
//!
//! The private mount namespace gives the child its own `/tmp`, `/var/tmp`,
//! `/dev/shm` and `/run`, hides the Unix sockets that Landlock cannot
//! control, puts a random identifier over `/etc/machine-id`, and makes
//! `<workspace>/.pent` and the config and the hooks of the git directory
//! read-only (see `linux_git.rs`).
//!
//! The PID namespace holds a private `proc` mount, so the child sees only
//! the processes of the sandbox, and no background process of the sandbox
//! outlives the command. `unshare(CLONE_NEWPID)` does not move the caller,
//! so the `pre_exec` hook forks twice; see [`fork_pid_namespace`].
//!
//! The two go together, and not every host gives them. In a container the
//! kernel refuses a new `proc` mount, because the runtime hides a part of
//! `/proc`. [`proc_isolation`] probes this one time before the first
//! `unshare`. Where the answer is [`ProcIsolation::Shared`], pent runs the
//! command without the PID namespace and names what the command can see.
//! There the first fork of the `pre_exec` hook stays as a stub that is a
//! child subreaper. When the command exits, the stub ends each orphan of
//! the tree; see [`fork_stub`].
//!
//! # Landlock architecture
//!
//! ```text
//! Ruleset (deny-all baseline)
//!   |
//!   +-- Allow workspace (rw), only with `pent run -w`
//!   +-- Allow mounts (per config)
//!   +-- Allow PATH dirs inside a system path (read+exec)
//!   +-- Allow execute paths (exec, no read)
//!   +-- Allow read paths (read only)
//!   +-- Allow system programs, libs and /nix/store (read+exec)
//!   +-- Allow /tmp, /var/tmp, /dev/shm (rw)
//!   +-- Allow /dev/null, /dev/tty, /dev/pts, ... (rw); /dev/urandom, ... (ro)
//!   +-- Allow /proc, /sys/devices/system/cpu, the cgroup limits (ro)
//! ```
//!
//! # `pre_exec` and async-signal safety
//!
//! The parent is multithreaded. Between `fork` and `exec` the child may only
//! use async-signal-safe functions. Thus the parent prepares all data before
//! `fork`: the Landlock ruleset file descriptor and its rules as C strings,
//! the UID and GID maps, the mount targets and the working directory. The
//! `pre_exec` hook uses only raw system calls on this data.
//!
//! # Private temporary and runtime directories
//!
//! `/tmp`, `/var/tmp`, `/dev/shm` and `/run` of the host hold the temporary
//! files, the shared memory and the control sockets of the programs of the
//! user. The child gets an empty tmpfs over each of them (see
//! [`PRIVATE_DIRS`]), and pent binds back only the paths that the session
//! needs: the workspace, the data directory, the working directory, each
//! configured path, each directory of `PATH` inside a system path, and the
//! system paths of [`PRIVATE_KEEP`]. See [`plan_private_dirs`].
//!
//! # Limits
//!
//! Landlock (ABI v6 and earlier) does not control `connect(2)` on Unix
//! sockets that have a path. A sandboxed process can connect to a socket file
//! that it finds, if the socket is not hidden by a mount. The private
//! directories above hide the sockets under `/tmp`, `/var/tmp` and `/run`.
//! A socket in the home directory needs a mask (see [`HOME_AGENT_SOCKETS`]),
//! and a socket that the profile names stays reachable. The full fix is a
//! `connect(2)` filter in the supervisor.

use crate::linux_landlock::{access, PreparedRuleset};
use crate::{NetworkMode, SandboxConfig, SandboxError};
use pent_rules::{ESCAPE_SOCKETS, HOME_AGENT_SOCKETS, RESOLVER_SOCKETS};
use std::ffi::{CStr, CString};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};

#[cfg(test)]
/// Minimum required Landlock ABI version.
pub const MIN_LANDLOCK_ABI: u32 = crate::linux_landlock::MIN_ABI;

/// System paths to allow read and execute access (programs, libraries,
/// config, etc.).
///
/// On NixOS, all binaries and libraries live in the immutable, world-readable
/// `/nix/store`. `/run/current-system` points into it. The setuid wrappers of
/// `/run/wrappers/bin` have no power: the child runs with `NO_NEW_PRIVS`. A
/// missing path is skipped.
///
/// A directory of `PATH` is in the base only when its canonical target is
/// inside one of these paths (see [`base_path_dirs`]).
const SYSTEM_PATHS: &[&str] = &[
    "/usr/bin",
    "/usr/sbin",
    "/bin",
    "/sbin",
    "/usr/lib",
    "/usr/lib64",
    "/lib",
    "/lib64",
    "/usr/share",
    "/etc",
    "/nix/store",
    "/run/current-system",
    "/run/wrappers/bin",
];

/// Temp paths to allow read/write access. Each one is an empty private tmpfs
/// (see [`PRIVATE_DIRS`]).
const TEMP_PATHS: &[&str] = &["/tmp", "/var/tmp", "/dev/shm"];

/// Device nodes with read/write access. `/dev/shm` is a temp path (see
/// [`TEMP_PATHS`]). `/dev/mqueue` is not in the list: add it to the
/// configuration if a tool needs it.
pub(crate) const DEV_RW_PATHS: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/tty",
    "/dev/pts",
    "/dev/ptmx",
];

/// Device nodes with read-only access.
///
/// `/dev/fd` and `/dev/std*` are not in the list: they are symbolic links
/// into `/proc/self/fd`. The `/proc` rule covers the link, and Landlock does
/// not control pipes and sockets that a process opens through it.
pub(crate) const DEV_READ_PATHS: &[&str] = &["/dev/random", "/dev/urandom"];

/// Proc paths to allow read access.
const PROC_PATHS: &[&str] = &["/proc"];

/// Sysfs paths to allow read access. A runtime sizes its thread pool from
/// the CPU files (`online`, `possible`, `cpu<N>/topology`). The limits of the
/// own cgroup come from [`cgroup_limit_files`].
const SYS_READ_PATHS: &[&str] = &["/sys/devices/system/cpu"];

/// The mount point of the unified cgroup hierarchy (cgroup v2).
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// The files of a cgroup that hold its limits. A runtime reads them from
/// the own cgroup and from each parent (Go, the JVM, .NET), and takes the
/// smallest limit. `cgroup.procs` and the other lists of processes are not
/// here: they name the processes of the host in the same cgroup.
const CGROUP_LIMIT_FILES: &[&str] = &[
    "cgroup.controllers",
    "cpu.max",
    "cpu.weight",
    "cpuset.cpus.effective",
    "cpuset.mems.effective",
    "memory.high",
    "memory.low",
    "memory.max",
    "memory.min",
    "memory.swap.max",
    "pids.max",
];

/// The files that hold the fixed identifier of the machine: the file of
/// systemd, and the copy of D-Bus that some distributions keep. The child
/// sees one random identifier for each run in their place (see
/// [`MachineIdMask`]).
const MACHINE_ID_PATHS: &[&str] = &["/etc/machine-id", "/var/lib/dbus/machine-id"];

// The sockets that the child hides are data in one place, in
// `pent_rules::class`: `ESCAPE_SOCKETS` (unless the configuration names
// the socket), `RESOLVER_SOCKETS` (when the network is not `Unrestricted`;
// then the C library uses `/etc/resolv.conf`) and `HOME_AGENT_SOCKETS`
// (unless the configuration names the socket). The sockets under
// `/run/user/<uid>` need no entry: [`PRIVATE_DIRS`] hides all of `/run`.

/// A directory that an empty tmpfs covers in the mount namespace of the
/// child.
struct PrivateDir {
    /// The directory of the host.
    path: &'static str,
    /// The mount data of the tmpfs.
    ///
    /// The data has no `size=`, so the tmpfs takes the kernel default of
    /// half of the memory. A build writes large temporary files, and a
    /// smaller limit breaks it.
    data: &'static CStr,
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
const PRIVATE_DIRS: &[PrivateDir] = &[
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
const PRIVATE_KEEP: &[&str] = &[
    "/run/current-system",
    "/run/booted-system",
    "/run/wrappers/bin",
    "/run/opengl-driver",
    "/run/opengl-driver-32",
];

/// The directories of the base, the private directories and the kernel
/// filesystems: no FUSE area is in them. Each path comes as written and in
/// its canonical form.
fn base_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = SYSTEM_PATHS
        .iter()
        .chain(TEMP_PATHS)
        .chain(PROC_PATHS)
        .chain(PRIVATE_KEEP)
        .chain(&["/sys", "/dev"])
        .map(PathBuf::from)
        .collect();
    roots.extend(PRIVATE_DIRS.iter().map(|d| PathBuf::from(d.path)));
    let real: Vec<PathBuf> = roots
        .iter()
        .filter_map(|p| std::fs::canonicalize(p).ok())
        .collect();
    roots.extend(real);
    roots.sort();
    roots.dedup();
    roots
}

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

/// The FUSE areas of [`crate::FuseAreas::OutsideBase`] below `root`.
///
/// The walk starts at `root` and goes down through each directory that
/// holds a path of `base`. Each other directory that it meets is an area.
/// A file and a symbolic link get no area; Landlock refuses them, as
/// before. The walk never enters a path of `base` or a private directory:
/// the tmpfs of the child hides the content of the host there.
///
/// `home` becomes an area too when no area holds it and it is not in the
/// base, or when it is below a private directory (the tests put it in
/// `/tmp`); the child then binds it back before FUSE covers it.
fn fuse_areas_in(
    root: &Path,
    base: &[PathBuf],
    private: &[PathBuf],
    home: Option<&Path>,
) -> Vec<PathBuf> {
    let in_base = |p: &Path| base.iter().any(|b| p.starts_with(b));
    let mut walk: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
    walk.insert(root.to_path_buf());
    for b in base {
        for a in b.ancestors().skip(1) {
            if a.starts_with(root) && !in_base(a) {
                walk.insert(a.to_path_buf());
            }
        }
    }
    let mut areas = Vec::new();
    for dir in &walk {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if walk.contains(&path) || in_base(&path) {
                continue;
            }
            if std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
                areas.push(path);
            }
        }
    }
    if let Some(home) = home.and_then(|h| std::fs::canonicalize(h).ok()) {
        let covered = areas.iter().any(|a| home.starts_with(a)) || walk.contains(&home);
        let private_child = private
            .iter()
            .any(|p| home.starts_with(p) && home.as_path() != p.as_path());
        if !covered && (private_child || !in_base(&home)) {
            areas.push(home);
        }
    }
    areas.sort();
    areas
}

/// The FUSE areas of [`crate::FuseAreas::OutsideBase`] on this host.
pub(crate) fn default_fuse_areas(home: Option<&Path>) -> Vec<PathBuf> {
    fuse_areas_in(Path::new("/"), &base_roots(), &private_roots(), home)
}

/// A destination for Landlock rules: the real ruleset, or the policy of the
/// FUSE server. Both get the same rules from `add_ruleset_rules`.
trait RuleSink {
    /// Grant `access` beneath `path`.
    fn add_rule(&mut self, path: &Path, access: u64);
}

impl RuleSink for PreparedRuleset {
    fn add_rule(&mut self, path: &Path, access: u64) {
        self.add(path, access);
    }
}

/// The Landlock policy of a sandbox as a list of path prefixes.
///
/// The FUSE server applies the grants of this policy in its areas. The
/// policy has the same rules as the real ruleset (see `add_ruleset_rules`).
/// Landlock binds a rule to an inode, so the policy keeps the canonical
/// path of each rule and also the path as written.
#[derive(Debug, Clone, Default)]
pub(crate) struct AccessPolicy {
    rules: Vec<(PathBuf, u64)>,
    /// The paths of the rules that were not a directory at the start: a
    /// regular file, or another file that is not a directory. Landlock binds
    /// such a rule to the inode of the file, so it gives nothing below the
    /// path, also when the program puts a directory in its place. The FUSE
    /// server checks paths, so it gives such a rule only to its own path
    /// (SEC-3).
    leaves: Vec<PathBuf>,
    /// Keep a rule for a path that does not exist. Landlock skips such a
    /// rule, but the FUSE server applies it to the path (see
    /// [`AccessPolicy::for_fuse`]).
    keep_missing: bool,
}

impl RuleSink for AccessPolicy {
    fn add_rule(&mut self, path: &Path, access: u64) {
        let forms = pent_rules::PathForms::of(path);
        // Landlock skips a rule for a path that does not exist.
        if forms.real().is_none() && !self.keep_missing {
            return;
        }
        let leaf = forms
            .real()
            .is_some_and(|real| std::fs::metadata(real).is_ok_and(|m| !m.is_dir()));
        for form in forms.into_paths() {
            if leaf && !self.leaves.contains(&form) {
                self.leaves.push(form.clone());
            }
            self.rules.push((form, access));
        }
    }
}

impl AccessPolicy {
    /// An empty policy for the FUSE server. It keeps the rules of the
    /// paths that do not exist yet: the server checks paths, not inodes,
    /// so a rule `write ~/made/**` lets the program make `~/made`.
    pub(crate) fn for_fuse() -> Self {
        Self {
            keep_missing: true,
            ..Self::default()
        }
    }

    /// The policy with one more rule: `access` beneath `path`.
    #[cfg(test)]
    pub(crate) fn with_rule(mut self, path: &Path, access: u64) -> Self {
        self.add_rule(path, access);
        self
    }

    /// The rules: each path with its rights.
    pub(crate) fn rules(&self) -> &[(PathBuf, u64)] {
        &self.rules
    }

    /// Return the Landlock rights that the policy grants for `path`. Landlock
    /// adds the rights of all rules on the path and on its ancestors.
    #[cfg(test)]
    pub(crate) fn rights(&self, path: &Path) -> u64 {
        self.rules
            .iter()
            .filter(|(p, _)| path.starts_with(p))
            .fold(0, |acc, (_, a)| acc | a)
    }

    /// The rights at `path` in a FUSE area: without the rules on
    /// the paths of `skip`, and without a rule that only lists
    /// ([`access::TRAVERSAL`]). The default paths list each directory from
    /// `/`, and a rule on a path lists each of its parents (the area root
    /// and each directory between it and the path) only so that Landlock
    /// lets the program walk to it. Landlock gives a right beneath its
    /// path, so such a right would list each directory below
    /// (`~/.ssh`, `~/.local/share/keyrings`, `~/.config/gh`). In an area a
    /// lookup needs no right: a listing asks instead, and an explicit
    /// `list` rule still decides through the rules of the chain, with no
    /// question.
    ///
    /// A rule on a path that was not a directory at the start gives only
    /// that path, as Landlock gives only the inode of the file (SEC-3).
    pub(crate) fn rights_in_area(&self, path: &Path, skip: &[PathBuf]) -> u64 {
        self.rules
            .iter()
            .filter(|(p, _)| path.starts_with(p) && !skip.contains(p))
            .filter(|(p, _)| path == p.as_path() || !self.leaves.contains(p))
            .filter(|(_, a)| *a != access::TRAVERSAL)
            .fold(0, |acc, (_, a)| acc | a)
    }
}

/// Check that Landlock is enabled and supports the minimum ABI.
///
/// # Errors
/// Returns `SandboxUnavailable` with a remediation if Landlock is absent,
/// disabled at boot, or too old.
pub fn check_available() -> Result<(), SandboxError> {
    crate::linux_landlock::abi_version().map(|_| ())
}

/// Check that this user can create a user namespace with a network
/// namespace and a PID namespace in it. The sandbox needs all three, and no
/// other privilege.
///
/// The check forks a short-lived child that calls `unshare`.
///
/// # Errors
/// * `SandboxUnavailable` with a remediation if the kernel refuses.
/// * `SpawnFailed` if the fork or the wait fails.
pub fn check_user_namespaces() -> Result<(), SandboxError> {
    // SAFETY: the child of the fork calls only the async-signal-safe
    // unshare(2) and _exit(2), so the fork is safe in a multithreaded
    // process.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(SandboxError::SpawnFailed(std::io::Error::last_os_error()));
    }
    if pid == 0 {
        // SAFETY: unshare(2) with integer flags.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ok =
            unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWPID) }
                == 0;
        let code = if ok {
            0
        } else {
            // The exit code carries the error number (all are below 256).
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EPERM)
                & 0xff
        };
        // SAFETY: _exit(2) ends the child without the atexit handlers of the
        // parent.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::_exit(code) };
    }
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: waitpid(2) on our own child with a valid status pointer.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        if ret == pid {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(SandboxError::SpawnFailed(err));
        }
    }
    if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
        return Ok(());
    }
    let errno = if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        libc::EPERM
    };
    Err(SandboxError::SandboxUnavailable {
        reason: format!(
            "this user cannot create a user namespace, a network namespace and a PID \
             namespace: {}",
            std::io::Error::from_raw_os_error(errno)
        ),
        remediation: "Let unprivileged users create user namespaces: set the sysctl \
                      user.max_user_namespaces above 0, and kernel.unprivileged_userns_clone \
                      to 1 where it exists. On Ubuntu 24.04 and later, also set \
                      kernel.apparmor_restrict_unprivileged_userns to 0, or add an AppArmor \
                      profile for pent"
            .to_string(),
    })
}

// ── The private `/proc` of the child (finding LS-3) ────────────────────────

/// The error number that the kernel gives when it refuses a new `proc`
/// mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcDenial(i32);

impl ProcDenial {
    /// The error of the mount that the kernel refused.
    #[must_use]
    pub fn error(self) -> std::io::Error {
        std::io::Error::from_raw_os_error(self.0)
    }

    /// The name of the error number.
    #[must_use]
    fn name(self) -> Option<&'static str> {
        match self.0 {
            libc::EPERM => Some("EPERM"),
            libc::EACCES => Some("EACCES"),
            libc::EINVAL => Some("EINVAL"),
            libc::ENOSYS => Some("ENOSYS"),
            libc::ENOMEM => Some("ENOMEM"),
            libc::EBUSY => Some("EBUSY"),
            _ => None,
        }
    }
}

impl std::fmt::Display for ProcDenial {
    /// Write the name of the error number, for example `EPERM`.
    ///
    /// The name, and not the message of the C library: a warning of pent
    /// must not hold the words that the sandbox prints for a denied
    /// access ("Operation not permitted"). A reader of the output, and a
    /// test, looks for those words.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.name() {
            Some(name) => write!(f, "{name}"),
            None => write!(f, "error number {}", self.0),
        }
    }
}

/// The kind of `/proc` that the child can get on this host.
///
/// The child needs a new PID namespace **and** a new `proc` mount to see
/// only the processes of the sandbox (finding LS-3 in
/// `docs/security/linux-sandbox.md`). The kernel gives a new `proc` mount to
/// a process that has no privilege on the host only when the mount namespace
/// already holds a `proc` mount that hides nothing. The rule is
/// `mount_too_revealing` in `fs/namespace.c`, and it looks at the mounts of
/// the namespace, not at the target of the new mount.
///
/// A container runtime hides a part of `/proc` with its own mounts, for
/// example on `/proc/acpi` and on `/proc/kcore`. Each inherited mount of a
/// child user namespace is locked, so pent can neither remove such a mount
/// nor move it away. The kernel then refuses a new `proc` mount with
/// `EPERM`, at any target: a mount on a fresh empty directory and a move of
/// it with `MS_MOVE` give the same error. Thus pent runs the command
/// without the PID namespace there, and it names what the command can see
/// (see [`ProcIsolation::warning_lines`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcIsolation {
    /// The child gets its own PID namespace and its own `proc` mount.
    Private,
    /// The kernel refuses a new `proc` mount. The child keeps the PID
    /// namespace and the `/proc` of this host.
    Shared(ProcDenial),
}

impl ProcIsolation {
    /// True when the child gets its own PID namespace and its own `/proc`.
    #[must_use]
    pub fn is_private(self) -> bool {
        matches!(self, Self::Private)
    }

    /// The lines that name what the command can see when the protection is
    /// absent. The list is empty when the child gets its own `/proc`.
    ///
    /// The caller prints one warning for each line.
    #[must_use]
    pub fn warning_lines(self) -> Vec<String> {
        self.warning_lines_from(&hidden_proc_paths_here())
    }

    /// The lines of [`ProcIsolation::warning_lines`], for the layout in
    /// `hidden`. The tests give the layout as data, so the lines do not
    /// follow the host of the test.
    fn warning_lines_from(self, hidden: &[String]) -> Vec<String> {
        let Self::Shared(denial) = self else {
            return Vec::new();
        };
        let mut lines = vec![format!(
            "pent cannot give the command a private /proc: the kernel refuses the mount \
             with {denial}"
        )];
        if hidden.is_empty() {
            lines.push("the kernel of this host refuses a new proc mount".to_string());
        } else {
            lines.push(format!(
                "a mount hides a part of /proc ({}), as a container runtime does",
                short_list(hidden)
            ));
        }
        lines.push(
            "thus the command keeps the PID namespace of this host and sees each process of it"
                .to_string(),
        );
        lines.push(
            "the command reads /proc/<pid>/cmdline of a neighbour, and a command line can hold \
             a token"
                .to_string(),
        );
        lines.push(
            "the command can send a signal to each process of this user: pentd, the monitor, \
             the shell"
                .to_string(),
        );
        lines
    }
}

/// Whether the mode of the spawn asks for a new PID namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PidNamespace {
    /// The sandbox asks for one.
    Wanted,
    /// A run without enforcement asks for none.
    NotWanted,
}

/// The `unshare` flag for the PID namespace of the child.
///
/// The PID namespace and the private `proc` mount go together: a child in a
/// new PID namespace that keeps the `/proc` of the host reads the PIDs of
/// another namespace there, and that confuses each tool. Thus a host that
/// gives no private `proc` mount gets no PID namespace either. See
/// [`ProcIsolation`].
fn pid_namespace_flag(wants: PidNamespace, isolation: ProcIsolation) -> libc::c_int {
    if wants == PidNamespace::Wanted && isolation.is_private() {
        libc::CLONE_NEWPID
    } else {
        0
    }
}

/// Join up to three paths for a message.
fn short_list(paths: &[String]) -> String {
    const SHOWN: usize = 3;
    let head = paths
        .iter()
        .take(SHOWN)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    if paths.len() > SHOWN {
        format!("{head} and more")
    } else {
        head
    }
}

/// One line of `/proc/self/mountinfo`.
struct MountLine<'a> {
    /// The identifier of the mount.
    id: &'a str,
    /// The identifier of the parent mount.
    parent: &'a str,
    /// The mount point.
    mount_point: &'a str,
    /// The type of the filesystem.
    fs_type: &'a str,
}

/// Read the fields of one line of `/proc/self/mountinfo`.
///
/// The line holds the identifier of the mount, the identifier of the parent
/// mount, the device, the root, the mount point and the mount options. Then
/// come optional fields, a `-`, the type of the filesystem and the source.
fn parse_mount_line(line: &str) -> Option<MountLine<'_>> {
    let (head, tail) = line.split_once(" - ")?;
    let mut fields = head.split(' ');
    let id = fields.next()?;
    let parent = fields.next()?;
    let _device = fields.next()?;
    let _root = fields.next()?;
    let mount_point = fields.next()?;
    let fs_type = tail.split(' ').next()?;
    Some(MountLine {
        id,
        parent,
        mount_point,
        fs_type,
    })
}

/// The paths that another mount hides inside a `proc` mount.
///
/// `mountinfo` is the content of `/proc/self/mountinfo`. A mount whose
/// parent is a `proc` mount hides the part of `/proc` at its mount point.
/// This is the layout that makes the kernel refuse a new `proc` mount; see
/// [`ProcIsolation`].
///
/// The kernel makes one exception that this function does not make: a mount
/// on a directory that is permanently empty hides nothing. Thus the list can
/// name one path more than the kernel counts. The list is a message for the
/// user, and [`proc_isolation`] gives the answer.
fn hidden_proc_paths(mountinfo: &str) -> Vec<String> {
    let lines: Vec<MountLine<'_>> = mountinfo.lines().filter_map(parse_mount_line).collect();
    let proc_ids: Vec<&str> = lines
        .iter()
        .filter(|m| m.fs_type == "proc")
        .map(|m| m.id)
        .collect();
    let mut out: Vec<String> = lines
        .iter()
        .filter(|m| proc_ids.contains(&m.parent))
        .map(|m| m.mount_point.to_string())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The paths that another mount hides inside the `/proc` of this host.
fn hidden_proc_paths_here() -> Vec<String> {
    std::fs::read_to_string("/proc/self/mountinfo")
        .map(|text| hidden_proc_paths(&text))
        .unwrap_or_default()
}

/// How many times [`probe_proc_isolation`] forked. The cache must make it
/// run one time for the life of the process.
#[cfg(test)]
static PROBE_RUNS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Ask whether the kernel gives the child its own PID namespace and its own
/// `/proc` on this host.
///
/// The answer comes from one probe, and the probe runs one time for the life
/// of the process.
///
/// The question must have an answer **before** the real child unshares. A
/// process cannot leave a PID namespace, and the `/proc` that it inherits
/// then names the processes of another namespace, which confuses each tool
/// that reads it.
#[must_use]
pub fn proc_isolation() -> ProcIsolation {
    static ANSWER: std::sync::OnceLock<ProcIsolation> = std::sync::OnceLock::new();
    *ANSWER.get_or_init(probe_proc_isolation)
}

#[cfg(test)]
thread_local! {
    /// A test of this crate sets this to run the sandbox as on a host that
    /// gives no private `proc` mount (a container): with no PID namespace.
    /// The flag holds for the thread of the test only.
    pub(crate) static TEST_NO_PID_NAMESPACE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// The answer of [`proc_isolation`] for a spawn. A test can ask for the
/// answer of a container; see `TEST_NO_PID_NAMESPACE`.
fn isolation_for_spawn() -> ProcIsolation {
    #[cfg(test)]
    if TEST_NO_PID_NAMESPACE.with(std::cell::Cell::get) {
        return ProcIsolation::Shared(ProcDenial(libc::EPERM));
    }
    proc_isolation()
}

/// Probe whether a new `proc` mount works on this host.
///
/// The probe forks a short-lived child, as [`check_user_namespaces`] does.
/// The child unshares a user namespace, a mount namespace and a PID
/// namespace, writes the identity maps, and forks again: only a child of
/// the process that unshares is in the new PID namespace. The grandchild
/// makes its mount tree private and mounts a new `proc` over `/proc`. The
/// exit status carries the answer: 0 for a mount that works, else the error
/// number of the step that failed.
///
/// Each mount of the probe lives in the mount namespace of the grandchild,
/// which the kernel removes with it. The probe changes nothing on the host.
fn probe_proc_isolation() -> ProcIsolation {
    #[cfg(test)]
    PROBE_RUNS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    // SAFETY: getuid/getgid have no preconditions.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    // The maps come from the parent: after `fork` the child may only call
    // async-signal-safe functions.
    let uid_map = format!("{uid} {uid} 1\n").into_bytes();
    let gid_map = format!("{gid} {gid} 1\n").into_bytes();

    // SAFETY: the child of the fork calls only async-signal-safe system
    // calls (see `probe_child`), so the fork is safe in a multithreaded
    // process.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return ProcIsolation::Shared(ProcDenial(errno_now()));
    }
    if pid == 0 {
        let code = probe_child(&uid_map, &gid_map);
        // SAFETY: _exit(2) ends the child without the atexit handlers of
        // the parent.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::_exit(code) };
    }
    match wait_for_code(pid) {
        Ok(0) => ProcIsolation::Private,
        Ok(code) => ProcIsolation::Shared(ProcDenial(code)),
        Err(errno) => ProcIsolation::Shared(ProcDenial(errno)),
    }
}

/// The error number of the last system call, or `EPERM` when the error
/// carries none.
fn errno_now() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EPERM)
}

/// An error number that fits in an exit code.
fn exit_code_of_errno() -> libc::c_int {
    errno_now() & 0xff
}

/// Wait for `pid` and return its exit code.
///
/// # Errors
/// Returns the error number of the `waitpid` that failed, or `EPERM` when a
/// signal ended the child.
fn wait_for_code(pid: libc::pid_t) -> Result<libc::c_int, i32> {
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: waitpid(2) on our own child with a valid status pointer.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        if ret == pid {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(err.raw_os_error().unwrap_or(libc::EPERM));
        }
    }
    if libc::WIFEXITED(status) {
        Ok(libc::WEXITSTATUS(status))
    } else {
        Err(libc::EPERM)
    }
}

/// The steps of the probe in the short-lived child. Returns the exit code:
/// 0 for a private `/proc`, else an error number.
///
/// Async-signal-safe. The function writes no message: the caller reports the
/// answer one time, with [`ProcIsolation::warning_lines`].
fn probe_child(uid_map: &[u8], gid_map: &[u8]) -> libc::c_int {
    if prepare_caps_for_userns().is_err() {
        return exit_code_of_errno();
    }
    // SAFETY: unshare(2) with integer flags.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let unshared =
        unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID) == 0 };
    if !unshared {
        return exit_code_of_errno();
    }
    // The same three writes as `setup_userns_mappings`, without its
    // messages.
    if write_proc_file(c"/proc/self/setgroups", b"deny").is_err()
        || write_proc_file(c"/proc/self/gid_map", gid_map).is_err()
        || write_proc_file(c"/proc/self/uid_map", uid_map).is_err()
    {
        return exit_code_of_errno();
    }
    // SAFETY: the child of this fork calls only async-signal-safe system
    // calls (see `probe_proc_mount`).
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return exit_code_of_errno();
    }
    if pid == 0 {
        let code = probe_proc_mount();
        // SAFETY: _exit(2) ends the grandchild at once.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::_exit(code) };
    }
    match wait_for_code(pid) {
        Ok(code) => code,
        Err(errno) => errno & 0xff,
    }
}

/// Mount a new `proc` over `/proc`, as [`MountPlan::apply`] does. Returns 0
/// or the error number. Async-signal-safe.
fn probe_proc_mount() -> libc::c_int {
    // Make the tree private, as the real child does. The result does not
    // change the answer: after `unshare(CLONE_NEWUSER | CLONE_NEWNS)` each
    // inherited mount is a slave already, so no mount of the probe reaches
    // the host.
    // SAFETY: mount(2) with static NUL-terminated strings.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let _ignored = unsafe {
        libc::mount(
            c"none".as_ptr(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    };
    // SAFETY: mount(2) with static NUL-terminated strings. The flags are
    // the flags of the real mount, because the kernel compares them with
    // the flags of the `proc` mount that the namespace already holds.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ret = unsafe {
        libc::mount(
            c"proc".as_ptr(),
            c"/proc".as_ptr(),
            c"proc".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            std::ptr::null(),
        )
    };
    if ret == 0 {
        0
    } else {
        exit_code_of_errno()
    }
}

/// Add all filesystem rules for `config` to `ruleset`.
///
/// * `read_files` - the files below `/sys` that the base reads (see
///   [`base_read_files`]).
fn add_ruleset_rules(
    ruleset: &mut impl RuleSink,
    config: &SandboxConfig,
    path_dirs: &[PathBuf],
    read_files: &[PathBuf],
    resolv_target: Option<&Path>,
) {
    // The workspace of `pent run -w`. Without the flag it is not in the
    // base. It keeps exec until phase 5, where exec asks.
    if let Some(workspace) = &config.workspace {
        ruleset.add_rule(workspace, access::ALL);
    }
    for mount in &config.mounts {
        let a = if mount.readonly {
            access::READ
        } else {
            access::ALL
        };
        ruleset.add_rule(&mount.path, a);
    }

    // Configured SandboxPaths (from profiles and TOML config).
    // traversal = ReadDir only (stat/list, no file reads or exec).
    // read = ReadFile | ReadDir (config files, libraries, data; no exec).
    // execute = ReadDir | Execute (binary directories, installed tools; no ReadFile).
    // read_write = all access rights.
    let (traversal, read, execute, rw) = config.paths.expand_paths();
    for (path, _) in &traversal {
        ruleset.add_rule(path, access::TRAVERSAL);
    }
    for (path, _) in &read {
        ruleset.add_rule(path, access::READ);
    }
    for (path, _) in &execute {
        ruleset.add_rule(path, access::EXECUTE_ONLY);
    }
    for (path, _) in &rw {
        ruleset.add_rule(path, access::ALL);
    }
    // PATH directories and system libraries: the dynamic linker must open()
    // binaries and shared libraries, so these get ReadFile too.
    for path_dir in path_dirs {
        ruleset.add_rule(path_dir, access::READ_EXECUTE);
    }
    for p in SYSTEM_PATHS {
        ruleset.add_rule(Path::new(p), access::READ_EXECUTE);
    }
    for p in TEMP_PATHS.iter().chain(DEV_RW_PATHS) {
        ruleset.add_rule(Path::new(p), access::ALL);
    }
    for p in DEV_READ_PATHS.iter().chain(PROC_PATHS) {
        ruleset.add_rule(Path::new(p), access::READ);
    }
    for p in read_files {
        ruleset.add_rule(p, access::READ);
    }
    // The `resolv.conf` of the proxy. On a host with `systemd-resolved`,
    // `/etc/resolv.conf` is a symbolic link into `/run`, and the target is
    // inside the private tmpfs of `/run`. No rule above covers that path,
    // and Landlock then refuses the read with `EACCES`. The child adds the
    // rule after the mounts, so the rule binds to the inode of the file of
    // pent (see `resolv_bind` and `PreparedRuleset::apply_in_child`).
    if let Some(path) = resolv_target {
        ruleset.add_rule(path, access::READ);
    }
}

/// Return the paths below `/sys` that the base gives for read: the CPU
/// files and the limit files of the own cgroup. The function reads
/// `/proc/self/cgroup` and the cgroup tree, so a spawn calls it one time.
fn base_read_files() -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = SYS_READ_PATHS.iter().map(PathBuf::from).collect();
    paths.extend(cgroup_limit_files());
    paths
}

/// Return the path of the own cgroup in the unified hierarchy, relative to
/// its root, from `proc_cgroup` (the text of `/proc/self/cgroup`).
///
/// Only the line of cgroup v2 (`0::/path`) counts. A path that is not
/// absolute, or that has a `.` or a `..` component, gives `None`.
fn unified_cgroup(proc_cgroup: &str) -> Option<PathBuf> {
    use std::path::Component;
    let path = Path::new(proc_cgroup.lines().find_map(|l| l.strip_prefix("0::"))?);
    if !path.is_absolute()
        || path
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return None;
    }
    path.strip_prefix("/").ok().map(Path::to_path_buf)
}

/// Return each file of [`CGROUP_LIMIT_FILES`] that exists in the cgroup
/// `cgroup` below `root`, or in a parent of it up to `root`.
fn cgroup_limit_files_in(root: &Path, cgroup: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for dir in cgroup.ancestors() {
        for name in CGROUP_LIMIT_FILES {
            let file = root.join(dir).join(name);
            if file.is_file() {
                files.push(file);
            }
        }
    }
    files
}

/// Return the limit files of the own cgroup and of its parents.
///
/// The child stays in the cgroup of pent, so the parent reads its own
/// `/proc/self/cgroup`. A host without the unified hierarchy at
/// [`CGROUP_ROOT`] (cgroup v1) gives no file.
fn cgroup_limit_files() -> Vec<PathBuf> {
    let root = Path::new(CGROUP_ROOT);
    if !root.join("cgroup.controllers").is_file() {
        return Vec::new();
    }
    let Ok(text) = std::fs::read_to_string("/proc/self/cgroup") else {
        return Vec::new();
    };
    unified_cgroup(&text).map_or_else(Vec::new, |cgroup| cgroup_limit_files_in(root, &cgroup))
}

/// Return the directories of `path_env` (a `PATH` value) that the base
/// holds, each with its canonical target.
///
/// A directory is in the base only when its canonical target is inside a
/// system path of [`SYSTEM_PATHS`]. A link such as `~/.nix-profile/bin`
/// reaches `/nix/store` and stays. A directory such as `~/.local/bin`,
/// `~/.cargo/bin` or `/usr/local/bin` is not in the base: an access there
/// needs a rule or a flag.
pub(crate) fn base_path_dirs(path_env: &str) -> Vec<PathBuf> {
    let roots: Vec<PathBuf> = SYSTEM_PATHS
        .iter()
        .map(PathBuf::from)
        .flat_map(|p| pent_rules::PathForms::of(p).into_paths())
        .collect();
    let mut dirs: Vec<PathBuf> = Vec::new();
    for dir in crate::env::resolve_path_dirs_from(path_env) {
        let forms = pent_rules::PathForms::of(dir);
        let Some(real) = forms.real() else {
            continue;
        };
        if !roots.iter().any(|root| real.starts_with(root)) {
            continue;
        }
        for path in forms.into_paths() {
            if !dirs.contains(&path) {
                dirs.push(path);
            }
        }
    }
    dirs
}

/// Build the Landlock ruleset for `config` (test helper).
///
/// # Errors
/// Returns `SandboxUnavailable` if Landlock is not usable.
#[cfg(test)]
pub fn build_landlock_ruleset(
    config: &SandboxConfig,
    path_dirs: &[PathBuf],
) -> Result<PreparedRuleset, SandboxError> {
    let mut ruleset = PreparedRuleset::create()?;
    add_ruleset_rules(&mut ruleset, config, path_dirs, &base_read_files(), None);
    Ok(ruleset)
}

// ── Raw helpers for the pre_exec hook ──────────────────────────────────────

/// Write a static message to the error output. Async-signal-safe.
pub(crate) fn write_stderr_static(msg: &'static [u8]) {
    // SAFETY: write(2) on fd 2 with a static buffer is async-signal-safe.
    // The result is ignored because no other channel for the error exists.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        libc::write(libc::STDERR_FILENO, msg.as_ptr().cast(), msg.len());
    }
}

/// Return the last OS error. `std::io::Error::last_os_error` does not
/// allocate, so this is async-signal-safe.
fn last_err(msg: &'static [u8]) -> std::io::Error {
    let err = std::io::Error::last_os_error();
    write_stderr_static(msg);
    err
}

/// Write all of `buf` to `fd`. Retries on EINTR and on a short write.
/// Async-signal-safe.
fn write_all_fd(fd: libc::c_int, mut buf: &[u8]) -> std::io::Result<()> {
    while !buf.is_empty() {
        // SAFETY: `buf` is a valid slice for `buf.len()` bytes.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(std::io::Error::from_raw_os_error(libc::EIO));
        }
        buf = buf.get(n.unsigned_abs()..).unwrap_or_default();
    }
    Ok(())
}

/// Open `path` for writing and write all of `buf` to it. Async-signal-safe.
pub(crate) fn write_proc_file(path: &std::ffi::CStr, buf: &[u8]) -> std::io::Result<()> {
    // SAFETY: `path` is a valid NUL-terminated string.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let result = write_all_fd(fd, buf);
    // SAFETY: `fd` is a file descriptor that this function opened.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::close(fd) };
    result
}

/// Bring up the loopback interface in the current network namespace.
///
/// Called after `unshare(CLONE_NEWNET)` for `LocalhostOnly` and `ProxyOnly`.
/// Async-signal-safe.
fn bring_up_loopback() -> std::io::Result<()> {
    const IFNAMSIZ: usize = 16;
    const IFF_UP: i16 = 0x1;

    /// Mirrors the C `struct ifreq` layout for SIOCGIFFLAGS / SIOCSIFFLAGS.
    #[repr(C)]
    struct IfReq {
        ifr_name: [u8; IFNAMSIZ],
        ifr_flags: i16,
        _pad: [u8; 22],
    }
    // Compile-time check that our hand-written layout matches the expected size.
    const _: () = assert!(std::mem::size_of::<IfReq>() == 40);

    let mut req = IfReq {
        ifr_name: [0; IFNAMSIZ],
        ifr_flags: 0,
        _pad: [0; 22],
    };
    req.ifr_name[0] = b'l';
    req.ifr_name[1] = b'o';

    // SAFETY: socket(2) with constant arguments.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if sock < 0 {
        return Err(last_err(b"pent: socket for loopback setup failed\n"));
    }
    // SAFETY: `req` is a valid `struct ifreq` for SIOCGIFFLAGS, and `sock`
    // is a socket that this function owns.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let got = unsafe {
        libc::ioctl(
            sock,
            libc::SIOCGIFFLAGS as _,
            std::ptr::addr_of_mut!(req).cast::<libc::c_void>(),
        )
    };
    let result = if got == 0 {
        req.ifr_flags |= IFF_UP;
        // SAFETY: as above, for SIOCSIFFLAGS.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let set = unsafe {
            libc::ioctl(
                sock,
                libc::SIOCSIFFLAGS as _,
                std::ptr::addr_of_mut!(req).cast::<libc::c_void>(),
            )
        };
        if set == 0 {
            Ok(())
        } else {
            Err(last_err(b"pent: SIOCSIFFLAGS on lo failed\n"))
        }
    } else {
        Err(last_err(b"pent: SIOCGIFFLAGS on lo failed\n"))
    };
    // SAFETY: `sock` is a file descriptor that this function opened.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::close(sock) };
    result
}

/// Write the UID and GID maps for a new user namespace.
///
/// The maps are identity maps that the parent prepared: the real UID and GID
/// map to themselves. The sandboxed process thus has the real UID of the
/// user (not root, not 65534). Async-signal-safe.
///
/// # Errors
/// Returns the OS error of the first write that fails. A failure is fatal:
/// without the maps the child runs as the overflow UID 65534.
fn setup_userns_mappings(uid_map: &[u8], gid_map: &[u8]) -> std::io::Result<()> {
    // An unprivileged process must write "deny" to setgroups before gid_map.
    write_proc_file(c"/proc/self/setgroups", b"deny")
        .map_err(|_| last_err(b"pent: write /proc/self/setgroups failed\n"))?;
    write_proc_file(c"/proc/self/gid_map", gid_map)
        .map_err(|_| last_err(b"pent: write /proc/self/gid_map failed\n"))?;
    write_proc_file(c"/proc/self/uid_map", uid_map)
        .map_err(|_| last_err(b"pent: write /proc/self/uid_map failed\n"))?;
    Ok(())
}

/// Clear the inheritable capability set and make the process dumpable.
///
/// A binary with file capabilities (for example an old install with
/// `setcap`) has two problems with the user namespace setup:
///
/// 1. The process is not dumpable. Its `/proc/self` files belong to root,
///    so the writes to `uid_map` fail with EACCES. `PR_SET_DUMPABLE` fixes
///    this.
/// 2. Linux 5.11 and later refuse `unshare(CLONE_NEWUSER)` with a non-empty
///    inheritable set. `capset` clears it.
///
/// Async-signal-safe.
fn prepare_caps_for_userns() -> std::io::Result<()> {
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const CAP_V3: u32 = 0x2008_0522;

    // SAFETY: prctl with integer arguments only.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) } != 0 {
        return Err(last_err(b"pent: prctl(PR_SET_DUMPABLE) failed\n"));
    }
    let mut hdr = CapHeader {
        version: CAP_V3,
        pid: 0,
    };
    let mut data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: `hdr` and `data` have the layout that capget(2) expects for
    // version 3 (two data words) and are writable.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::syscall(libc::SYS_capget, &raw mut hdr, data.as_mut_ptr()) } != 0 {
        return Err(last_err(b"pent: capget failed\n"));
    }
    if data.iter().all(|d| d.inheritable == 0) {
        return Ok(());
    }
    for d in &mut data {
        d.inheritable = 0;
    }
    // SAFETY: the same valid buffers, now read by capset(2).
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::syscall(libc::SYS_capset, &raw mut hdr, data.as_ptr()) } != 0 {
        return Err(last_err(b"pent: capset failed\n"));
    }
    Ok(())
}

/// Mark all file descriptors from 3 up as close-on-exec, so that file
/// descriptors of the embedding program that are not `O_CLOEXEC` do not leak
/// into the child. The socket pairs and the ruleset stay usable until `exec`.
/// Async-signal-safe.
fn cloexec_inherited_fds() {
    const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
    // SAFETY: close_range(2) with integer arguments only.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ret = unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, CLOSE_RANGE_CLOEXEC) };
    if ret == 0 {
        return;
    }
    // Fallback for kernels before 5.11 (only possible with `no_enforcement`,
    // because Landlock ABI v3 needs Linux 6.2).
    for fd in 3..4096 {
        // SAFETY: fcntl(2) on a number; EBADF for a closed number is harmless.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
}

// ── The supervisors of the PID namespace ───────────────────────────────────

/// The process that the supervisor of this process waits for. A signal
/// handler reaches only a static, so the PID lives here.
static SUPERVISED_PID: AtomicI32 = AtomicI32::new(0);

/// The signals that a supervisor passes on.
///
/// The terminal sends `SIGINT`, `SIGQUIT` and `SIGWINCH` to the whole
/// process group. A process group holds its members across a PID namespace,
/// so the command gets these signals directly and needs no relay. The other
/// signals come from `kill`, and pent sends them to the direct child.
const FORWARDED_SIGNALS: [libc::c_int; 4] =
    [libc::SIGTERM, libc::SIGHUP, libc::SIGUSR1, libc::SIGUSR2];

/// The parent of the stub of a session with no PID namespace, or 0 in
/// each other supervisor. The handler of `SIGTERM` compares it with
/// `getppid()`: see [`forward_signal`].
static STUB_PARENT: AtomicI32 = AtomicI32::new(0);

/// The value that marks a `SIGTERM` of [`request_end`].
const END_REQUEST: usize = 0x7065_6e74;

/// Ask the sandbox child `pid` to end the session now.
///
/// The call sends `SIGTERM` with a value (`sigqueue(3)`). A supervisor of
/// pent then sends `SIGKILL` to the command, and the stub of a session
/// with no PID namespace ends each orphan before it exits. A child with no
/// supervisor (a run without enforcement) gets a plain `SIGTERM`.
///
/// # Errors
/// Returns the OS error of `sigqueue(3)`, for example `ESRCH` when the
/// child is gone.
pub fn request_end(pid: u32) -> std::io::Result<()> {
    let pid =
        libc::pid_t::try_from(pid).map_err(|_| std::io::Error::from_raw_os_error(libc::ESRCH))?;
    let value = libc::sigval {
        sival_ptr: END_REQUEST as *mut libc::c_void,
    };
    // SAFETY: sigqueue(3) with integer arguments and a value that carries
    // no pointer to memory.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::sigqueue(pid, libc::SIGTERM, value) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Pass the signal to the supervised process. Async-signal-safe.
///
/// A `SIGTERM` that must end the session sends `SIGKILL` instead: a
/// `SIGTERM` of [`request_end`], or the parent-death signal of the stub of
/// a session with no PID namespace (its parent is then not
/// [`STUB_PARENT`]). Each other `SIGTERM` goes on as it is, so that the
/// command can stop in its own way.
extern "C" fn forward_signal(
    sig: libc::c_int,
    info: *mut libc::siginfo_t,
    _context: *mut libc::c_void,
) {
    let pid = SUPERVISED_PID.load(Ordering::Relaxed);
    if pid <= 0 {
        return;
    }
    // SAFETY: `__errno_location` gives the `errno` of this thread. The
    // handler keeps the value of the code that it interrupts.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let saved_errno = unsafe { *libc::__errno_location() };
    let mut send = sig;
    if sig == libc::SIGTERM && (is_end_request(info) || stub_parent_gone()) {
        send = libc::SIGKILL;
    }
    // SAFETY: kill(2) with integer arguments only.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::kill(pid, send) };
    // SAFETY: as above.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { *libc::__errno_location() = saved_errno };
}

/// Whether `info` is the `SIGTERM` of [`request_end`]. Async-signal-safe.
fn is_end_request(info: *const libc::siginfo_t) -> bool {
    if info.is_null() {
        return false;
    }
    // SAFETY: the kernel gives a valid `siginfo_t` to a handler with
    // `SA_SIGINFO`. The value field holds data for `SI_QUEUE`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        (*info).si_code == libc::SI_QUEUE && (*info).si_value().sival_ptr as usize == END_REQUEST
    }
}

/// Whether this process is the stub of a session with no PID namespace and
/// its parent is gone: the `SIGTERM` is then its parent-death signal (see
/// [`fork_stub`]). Async-signal-safe.
fn stub_parent_gone() -> bool {
    let parent = STUB_PARENT.load(Ordering::Relaxed);
    // SAFETY: getppid(2) has no preconditions.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    parent > 0 && unsafe { libc::getppid() } != parent
}

/// Install [`forward_signal`] for each signal of [`FORWARDED_SIGNALS`].
/// Async-signal-safe.
fn install_signal_forwarders() {
    for sig in FORWARDED_SIGNALS {
        // SAFETY: a zeroed `sigaction` is a valid, empty structure, and the
        // code below fills each field that `sigaction(2)` reads.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
        act.sa_sigaction = forward_signal as *const () as usize;
        act.sa_flags = libc::SA_RESTART | libc::SA_SIGINFO;
        // SAFETY: `act` is a valid, writable structure, and then a valid
        // structure that sigaction(2) reads.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            libc::sigemptyset(&raw mut act.sa_mask);
            libc::sigaction(sig, &raw const act, std::ptr::null_mut());
        }
    }
}

/// Close every inherited descriptor above the standard three, except
/// the descriptors in `keep`, which must be in ascending order.
///
/// A supervisor must not keep the error pipe of `Command::spawn` open: the
/// parent reads that pipe until every copy of it is closed, and it holds
/// the spawn until then. Async-signal-safe.
fn close_inherited_fds(keep: &[libc::c_int]) {
    let mut ok = true;
    let mut first: libc::c_int = 3;
    for last in keep
        .iter()
        .map(|k| k.saturating_sub(1))
        .chain(std::iter::once(i32::MAX))
    {
        if first <= last {
            // SAFETY: close_range(2) with integer arguments only.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let ret =
                unsafe { libc::syscall(libc::SYS_close_range, first as u32, last as u32, 0u32) };
            ok = ok && ret == 0;
        }
        first = last.saturating_add(2).max(first);
    }
    if ok {
        return;
    }
    for fd in 3..4096 {
        if keep.contains(&fd) {
            continue;
        }
        // SAFETY: close(2) on a number; EBADF for a closed number is
        // harmless.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::close(fd) };
    }
}

/// End this process like the wait status `status`. Async-signal-safe; it
/// never returns.
fn exit_like(status: libc::c_int) -> ! {
    if libc::WIFEXITED(status) {
        // SAFETY: _exit(2) with an integer argument.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::_exit(libc::WEXITSTATUS(status)) };
    }
    if libc::WIFSIGNALED(status) {
        let sig = libc::WTERMSIG(status);
        // SAFETY: a zeroed `sigaction` is a valid, empty structure. The
        // default action must apply, and the signal must not be blocked,
        // so that `raise` ends this process with the same reason.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let mut act: libc::sigaction = std::mem::zeroed();
            act.sa_sigaction = libc::SIG_DFL;
            libc::sigemptyset(&raw mut act.sa_mask);
            libc::sigaction(sig, &raw const act, std::ptr::null_mut());
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&raw mut set);
            libc::sigaddset(&raw mut set, sig);
            libc::sigprocmask(libc::SIG_UNBLOCK, &raw const set, std::ptr::null_mut());
            libc::raise(sig);
            // `raise` returned, so the default action does not end this
            // process. Use the convention of the shell.
            libc::_exit(128_i32.saturating_add(sig));
        }
    }
    // SAFETY: _exit(2) with an integer argument.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::_exit(1) };
}

/// Wait for `pid`, pass the signals on to it, and reap every other child.
/// Returns the wait status of `pid`. Async-signal-safe.
fn wait_and_reap(pid: libc::pid_t) -> libc::c_int {
    SUPERVISED_PID.store(pid, Ordering::Relaxed);
    install_signal_forwarders();
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: waitpid(2) on the children of this process, with a
        // writable status.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let done = unsafe { libc::waitpid(-1, &raw mut status, 0) };
        if done == pid {
            return status;
        }
        if done < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            // ECHILD: the supervised process is gone and left no status.
            write_stderr_static(b"pent: the sandbox supervisor lost the command\n");
            // SAFETY: _exit(2) with an integer argument.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::_exit(1) };
        }
    }
}

/// Read all of `buf` from `fd`. Returns the number of bytes.
/// Async-signal-safe.
fn read_all_fd(fd: libc::c_int, buf: &mut [u8]) -> usize {
    let mut filled = 0usize;
    while filled < buf.len() {
        let Some(rest) = buf.get_mut(filled..) else {
            break;
        };
        // SAFETY: `rest` is a valid, writable slice of `rest.len()` bytes.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let n = unsafe { libc::read(fd, rest.as_mut_ptr().cast(), rest.len()) };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if n == 0 {
            break;
        }
        filled = filled.saturating_add(n.unsigned_abs());
    }
    filled
}

/// The supervisor that stays in the old PID namespace. It is the direct
/// child of pent, so its status is the status that pent reports.
///
/// PID 1 of the new namespace cannot end itself with a signal (the kernel
/// drops a signal with the default action for the init of a namespace), so
/// it sends the wait status of the command through `status_fd`, and this
/// supervisor ends itself with that status.
///
/// Async-signal-safe; it never returns.
fn supervise_outer(init: libc::pid_t, status_fd: libc::c_int, grafts: Option<libc::c_int>) -> ! {
    if let Some(ctl) = grafts {
        // PID 1 of the namespace is the one child of this supervisor: the
        // orphans of the session go to PID 1, so no zombie stays here.
        serve_grafts_for(ctl, init, Reap::OnlyAtEnd);
    }
    let status = wait_and_reap(init);
    let mut buf = [0u8; 4];
    if read_all_fd(status_fd, &mut buf) == buf.len() {
        exit_like(libc::c_int::from_ne_bytes(buf));
    }
    exit_like(status)
}

/// When a supervisor that serves the grafts reaps its other children.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reap {
    /// While it serves: the stub with no PID namespace is a subreaper, and
    /// each orphan that ends during the run is a zombie of the stub.
    WhileServing,
    /// Only after `child` ends: the supervisor has no other child.
    OnlyAtEnd,
}

/// Serve the graft requests of pent until `child` ends; see
/// `linux_graft.rs`. The signals of pent reach `child` meanwhile.
/// Async-signal-safe.
fn serve_grafts_for(ctl: libc::c_int, child: libc::pid_t, reap: Reap) {
    SUPERVISED_PID.store(child, Ordering::Relaxed);
    install_signal_forwarders();
    match reap {
        Reap::WhileServing => {
            let mut tick = || reap_finished_except(child);
            crate::linux_graft::serve_grafts(ctl, child, Some(&mut tick));
        }
        Reap::OnlyAtEnd => crate::linux_graft::serve_grafts(ctl, child, None),
    }
}

/// The most children that one call of [`reap_finished_except`] reaps. A
/// tree that makes zombies as fast as the stub reaps them must not stop
/// the service of the grafts.
const MAX_REAPS_PER_TICK: usize = 1024;

/// Reap each finished child of this process, but not `command`: the
/// status of the command is the status of the run, and `wait_and_reap`
/// takes it. Async-signal-safe.
///
/// `waitid(WNOWAIT)` names a finished child and leaves it a zombie. Only a
/// child that is not `command` is then reaped. When the finished child is
/// `command`, the call stops: the service ends soon, and `wait_and_reap`
/// reaps the rest.
fn reap_finished_except(command: libc::pid_t) {
    for _ in 0..MAX_REAPS_PER_TICK {
        // SAFETY: a zeroed `siginfo_t` is valid. With `WNOHANG`, waitid(2)
        // leaves `si_pid` at 0 when no child has finished.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: waitid(2) on the children of this process, with a
        // writable `siginfo_t`.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe {
            libc::waitid(
                libc::P_ALL,
                0,
                &raw mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        // SAFETY: waitid(2) filled `info`, or left it zeroed.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let pid = unsafe { info.si_pid() };
        if ret != 0 || pid <= 0 || pid == command {
            return;
        }
        // SAFETY: waitpid(2) on a finished child of this process, with no
        // status.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
    }
}

/// What the sandbox does with an orphan of the command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Orphans {
    /// The sandbox ends each orphan when the command exits: PID 1 of the
    /// PID namespace does it, or the stub without a PID namespace (see
    /// [`fork_stub`]).
    End,
    /// A run without enforcement keeps them, as a plain shell does.
    Keep,
}

/// The children list of this thread. The stub is the one thread of its
/// process, so the file names each child of the process.
const CHILDREN_FILE: &CStr = c"/proc/thread-self/children";

/// The time that [`end_orphans`] waits for the orphans after the first
/// `SIGKILL`. A process in an uninterruptible sleep does not die before
/// its sleep ends, and the run must not wait for it without end.
const ORPHAN_DEADLINE: libc::timespec = libc::timespec {
    tv_sec: 5,
    tv_nsec: 0,
};

/// The pause between two reads of the children list in [`end_orphans`].
const ORPHAN_POLL: libc::timespec = libc::timespec {
    tv_sec: 0,
    tv_nsec: 10_000_000,
};

/// Make this process a child subreaper, and open the children list of this
/// thread. Async-signal-safe.
///
/// The subreaper gets each orphan of its tree in place of the init of the
/// container. It needs no privilege. The descriptor of the list opens
/// before the command forks, so no mount of the command can change it.
///
/// Returns `None` and writes a warning when a step fails: the run goes on,
/// but an orphan can then outlive it.
fn become_subreaper() -> Option<libc::c_int> {
    // SAFETY: prctl(2) with integer arguments only.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } != 0 {
        write_stderr_static(
            b"pent: the sandbox cannot become a subreaper: a background process can outlive the command\n",
        );
        return None;
    }
    // SAFETY: open(2) on a NUL-terminated literal.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe { libc::open(CHILDREN_FILE.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        write_stderr_static(
            b"pent: the sandbox cannot read its children: a background process can outlive the command\n",
        );
        return None;
    }
    Some(fd)
}

/// The PIDs of a children list: decimal numbers, each followed by a space.
///
/// A read can stop in the middle of a number, so a number without a space
/// after it is not a PID: a part of "12345" is "123", the PID of another
/// process. Only a PID above 0 comes out, because `kill(0)` and `kill(-1)`
/// reach processes outside the tree. No allocation.
fn child_pids(list: &[u8]) -> impl Iterator<Item = libc::pid_t> + '_ {
    let complete = match list.iter().rposition(|b| *b == b' ') {
        Some(end) => list.get(..end).unwrap_or_default(),
        None => &[],
    };
    complete
        .split(|b| *b == b' ')
        .filter_map(|digits| {
            if digits.is_empty() {
                return None;
            }
            digits.iter().try_fold(0, |pid: libc::pid_t, b| {
                let digit = libc::pid_t::from(b.checked_sub(b'0').filter(|d| *d <= 9)?);
                pid.checked_mul(10)?.checked_add(digit)
            })
        })
        .filter(|pid| *pid > 0)
}

/// The steps of [`end_tree`]. The stub does them with system calls
/// ([`StubTree`]); a test drives a model of a tree.
trait OrphanTree {
    /// Read the children list into `buf` and return the number of bytes.
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize>;
    /// Send `SIGKILL` to the child `pid`.
    fn kill(&mut self, pid: libc::pid_t);
    /// Reap the child `pid` when it has ended. Returns true when it is
    /// reaped. Never blocks.
    fn reap(&mut self, pid: libc::pid_t) -> bool;
    /// Whether the deadline has passed.
    fn expired(&mut self) -> bool;
    /// Wait a short time before the next read.
    fn pause(&mut self);
}

/// The result of [`end_tree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OrphanEnd {
    /// The children list is empty.
    Done,
    /// The children list cannot be read.
    ReadFailed,
    /// The deadline passed. The value is the number of children in the
    /// last list.
    Left(usize),
}

/// End each child in the children list of `tree`. Async-signal-safe: no
/// allocation, one buffer on the stack.
///
/// Each loop reads the list, sends `SIGKILL` to each child in it, and
/// reaps each child that has ended. A child of a killed process then comes
/// up to the stub, and a later loop gets it. The loop ends when the list is
/// empty, or when the deadline passes: a child in an uninterruptible sleep
/// does not die, and a tree can fork as fast as the stub kills.
///
/// Each `kill` and each `reap` names a PID of the list that this loop
/// read, and the kills come before the reaps. Thus no PID that the loop
/// reaped gets a signal later.
fn end_tree(tree: &mut impl OrphanTree) -> OrphanEnd {
    let mut buf = [0u8; 4096];
    loop {
        let n = match tree.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return OrphanEnd::ReadFailed,
        };
        let list = buf.get(..n).unwrap_or_default();
        let count = child_pids(list).count();
        if count == 0 {
            return OrphanEnd::Done;
        }
        if tree.expired() {
            return OrphanEnd::Left(count);
        }
        for pid in child_pids(list) {
            tree.kill(pid);
        }
        let mut reaped = 0usize;
        for pid in child_pids(list) {
            if tree.reap(pid) {
                reaped = reaped.saturating_add(1);
            }
        }
        if reaped < count {
            tree.pause();
        }
    }
}

/// The children of the stub, with real system calls. Async-signal-safe.
struct StubTree {
    /// The children list; see [`become_subreaper`].
    fd: libc::c_int,
    /// The end of the wait, on `CLOCK_MONOTONIC`.
    deadline: libc::timespec,
}

impl StubTree {
    /// The tree of the list `fd`, with the deadline [`ORPHAN_DEADLINE`]
    /// from now.
    fn new(fd: libc::c_int) -> Self {
        let now = monotonic_now();
        Self {
            fd,
            deadline: libc::timespec {
                tv_sec: now.tv_sec.saturating_add(ORPHAN_DEADLINE.tv_sec),
                tv_nsec: now.tv_nsec,
            },
        }
    }
}

/// The time of `CLOCK_MONOTONIC`. Async-signal-safe.
fn monotonic_now() -> libc::timespec {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime(2) writes into a valid `timespec`. It cannot
    // fail for `CLOCK_MONOTONIC` and a valid pointer.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut now) };
    now
}

impl OrphanTree for StubTree {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // SAFETY: `buf` is a valid, writable buffer of `buf.len()` bytes.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let n = unsafe { libc::pread(self.fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(n.unsigned_abs())
    }

    fn kill(&mut self, pid: libc::pid_t) {
        // SAFETY: kill(2) with integer arguments only; `pid` is a child of
        // this process (see `end_orphans`).
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }

    fn reap(&mut self, pid: libc::pid_t) -> bool {
        // SAFETY: waitpid(2) on a child of this process, with no status.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let done = unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
        // A negative value with `ECHILD` also says that the child is gone.
        done == pid
            || (done < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD))
    }

    fn expired(&mut self) -> bool {
        let now = monotonic_now();
        (now.tv_sec, now.tv_nsec) >= (self.deadline.tv_sec, self.deadline.tv_nsec)
    }

    fn pause(&mut self) {
        let pause = ORPHAN_POLL;
        // SAFETY: nanosleep(2) reads a valid `timespec`; an early end by a
        // signal only makes the pause shorter.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::nanosleep(&raw const pause, std::ptr::null_mut()) };
    }
}

/// Write `n` in decimal digits at the end of `buf`, and return the digits.
/// No allocation.
fn decimal(mut n: usize, buf: &mut [u8; 20]) -> &[u8] {
    let mut start = buf.len();
    while let Some(next) = start.checked_sub(1) {
        start = next;
        if let Some(slot) = buf.get_mut(start) {
            // `n % 10` is below 10, so the cast keeps the value.
            #[allow(clippy::cast_possible_truncation)]
            {
                *slot = b'0'.saturating_add((n % 10) as u8);
            }
        }
        n /= 10;
        if n == 0 {
            break;
        }
    }
    buf.get(start..).unwrap_or_default()
}

/// Write the line that names the children that did not end in time.
/// Async-signal-safe.
fn write_orphans_left(count: usize) {
    const HEAD: &[u8] = b"pent: ";
    const TAIL: &[u8] =
        b" processes of the sandbox did not stop after SIGKILL in 5 s: they can outlive the command\n";
    let mut digits = [0u8; 20];
    let digits = decimal(count, &mut digits);
    let mut line = [0u8; 160];
    let mut len = 0usize;
    for part in [HEAD, digits, TAIL] {
        let end = len.saturating_add(part.len());
        if let Some(slot) = line.get_mut(len..end) {
            slot.copy_from_slice(part);
            len = end;
        }
    }
    // Nothing can answer a failed write to stderr.
    let _ = write_all_fd(2, line.get(..len).unwrap_or_default());
}

/// End each process that the stub still has as a child, after the end of
/// the command. Async-signal-safe.
///
/// Each orphan of the tree is a child of the stub (the stub is a
/// subreaper), or a child of a subreaper in the tree. [`end_tree`] kills
/// and reaps them until the list is empty or [`ORPHAN_DEADLINE`] passes.
/// After the deadline the stub writes one line and ends like the command.
///
/// Why each PID is a process of the tree: a child stays a child of the
/// stub until the stub reaps it, also as a zombie, and the kernel does not
/// give its PID to another process before that. Only the stub reaps its
/// children (`SIGCHLD` has the default action, see [`fork_stub`]), and it
/// reaps a listed child only after the kill. During the run it reaps only
/// a child that has ended, and it sends no signal then (see
/// [`reap_finished_except`]). Thus each `kill` reaches a child of the stub.
fn end_orphans(children: Option<libc::c_int>) {
    // The command is gone. A forwarded signal must not reach its old PID.
    SUPERVISED_PID.store(0, Ordering::Relaxed);
    let Some(fd) = children else {
        return;
    };
    match end_tree(&mut StubTree::new(fd)) {
        OrphanEnd::Done => {}
        OrphanEnd::ReadFailed => write_stderr_static(
            b"pent: the sandbox cannot read its children: a background process can outlive the command\n",
        ),
        OrphanEnd::Left(count) => write_orphans_left(count),
    }
}

/// Make the stub of a session with no PID namespace: the caller stays as
/// the stub, and only the command returns. Async-signal-safe.
///
/// The stub is the direct child of pent. Without FUSE areas it forks
/// before the `unshare` and stays in the user namespace of pent; with them
/// it is the graft helper in the namespaces of the session, above the
/// nested user namespace of the command. Thus the walk up the parents of a
/// question never takes the stub. It is a child subreaper (see
/// [`become_subreaper`]), it serves the grafts when the session has FUSE
/// areas (`grafts`) and reaps each orphan that ends meanwhile, it passes
/// the signals and the status of the command, and it ends each orphan of
/// the tree when the command exits (see [`end_orphans`]). It ends like the
/// command.
///
/// The parent-death signal of the stub is `SIGTERM`, not `SIGKILL`: when
/// pent dies, the handler sends `SIGKILL` to the command (see
/// [`forward_signal`]), and the stub then ends the orphans. A `SIGKILL`
/// would end the stub before that, and the orphans would go to the init of
/// the container.
///
/// # Errors
/// Returns the OS error of `fork(2)` or of `prctl(2)`.
fn fork_stub(grafts: Option<libc::c_int>) -> std::io::Result<()> {
    // With `SIG_IGN` or a handler with `SA_NOCLDWAIT` for `SIGCHLD`, the
    // kernel reaps a child itself and can give its PID to another process;
    // see `end_orphans`. The default action keeps each zombie.
    // SAFETY: signal(2) with integer arguments only.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) };
    // SAFETY: getppid(2) has no preconditions.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let parent = unsafe { libc::getppid() };
    let children = become_subreaper();
    // SAFETY: fork(2) has no preconditions. The child uses only
    // async-signal-safe calls.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let command = unsafe { libc::fork() };
    if command < 0 {
        return Err(last_err(b"pent: fork of the command failed\n"));
    }
    if command > 0 {
        let mut keep = [-1 as libc::c_int; 2];
        let mut kept = 0usize;
        for fd in [grafts, children].into_iter().flatten() {
            if let Some(slot) = keep.get_mut(kept) {
                *slot = fd;
                kept = kept.saturating_add(1);
            }
        }
        let keep = keep.get_mut(..kept).unwrap_or_default();
        keep.sort_unstable();
        close_inherited_fds(keep);
        SUPERVISED_PID.store(command, Ordering::Relaxed);
        STUB_PARENT.store(parent, Ordering::Relaxed);
        install_signal_forwarders();
        // The old parent-death signal (`SIGKILL`) holds until this call, so
        // the stub has a parent-death signal at each moment.
        // SAFETY: prctl(2) with integer arguments only.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0) } != 0 {
            write_stderr_static(b"pent: prctl(PR_SET_PDEATHSIG) failed in the stub\n");
        }
        // A second guard, as in `ChildPlan::run`: when pent is already gone,
        // no parent-death signal comes after the call above.
        // SAFETY: getppid(2) has no preconditions.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { libc::getppid() } != parent {
            // SAFETY: kill(2) with integer arguments only; `command` is a
            // child of this process that nobody reaped.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::kill(command, libc::SIGKILL) };
        }
        if let Some(ctl) = grafts {
            serve_grafts_for(ctl, command, Reap::WhileServing);
        }
        let status = wait_and_reap(command);
        end_orphans(children);
        exit_like(status);
    }
    if let Some(fd) = children {
        // The command keeps no descriptor of the stub.
        // SAFETY: close(2) on the descriptor that `become_subreaper` opened.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::close(fd) };
    }
    // SAFETY: prctl(2) with integer arguments only. `fork` clears the
    // parent-death signal, so the command sets it again.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0 {
        return Err(last_err(b"pent: prctl(PR_SET_PDEATHSIG) failed\n"));
    }
    Ok(())
}

/// Enter a nested user namespace with the same identity maps, so that the
/// program has no capability over the mounts of the session.
/// Async-signal-safe.
///
/// # Errors
/// Returns the OS error of `unshare(2)` or of a write of the maps.
fn enter_nested_userns(uid_map: &[u8], gid_map: &[u8]) -> std::io::Result<()> {
    // SAFETY: unshare(2) with integer flags.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
        return Err(last_err(b"pent: the nested user namespace failed\n"));
    }
    setup_userns_mappings(uid_map, gid_map)
}

/// The supervisor that is PID 1 of the new PID namespace. It reaps the
/// orphans of the session. When it exits, the kernel ends every other
/// process of the namespace.
///
/// Async-signal-safe; it never returns.
fn supervise_init(command: libc::pid_t, status_fd: libc::c_int) -> ! {
    let status = wait_and_reap(command);
    // The outer supervisor needs the real status; see `supervise_outer`.
    // Nothing can answer a failure here, and the exit code below still
    // carries the reason.
    let _ = write_all_fd(status_fd, &status.to_ne_bytes());
    exit_like(status)
}

/// Make the two supervisors of the new PID namespace. Only the command
/// returns from this function; each supervisor ends its process.
///
/// `unshare(CLONE_NEWPID)` does not move the caller, so the first child of
/// the caller is PID 1 of the new namespace. The command must not be that
/// PID 1: the kernel drops each signal that has the default action for the
/// init of a namespace, so `kill` and the terminal could not stop the
/// command. Thus pent forks twice:
///
/// 1. the stub, in the old namespace: it is the direct child of pent, and
///    it passes the status and the signals of PID 1. With FUSE areas it is
///    also the graft helper (`grafts`);
/// 2. PID 1 of the new namespace: it reaps the orphans of the session and
///    passes the status and the signals of the command;
/// 3. the command, PID 2.
///
/// Each step gets `PR_SET_PDEATHSIG`, so the whole namespace ends when pent
/// ends. Async-signal-safe.
///
/// # Errors
/// Returns the OS error of `pipe2(2)`, of `fork(2)` or of `prctl(2)`.
fn fork_pid_namespace(grafts: Option<libc::c_int>) -> std::io::Result<()> {
    // The pipe that carries the wait status of the command from PID 1 of
    // the namespace to the stub; see `supervise_outer`.
    let mut pipe_fds = [-1 as libc::c_int; 2];
    // SAFETY: pipe2(2) writes two descriptors into a valid array.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(last_err(b"pent: the status pipe of the sandbox failed\n"));
    }
    let (read_fd, write_fd) = (pipe_fds[0], pipe_fds[1]);
    // SAFETY: fork(2) has no preconditions. The child uses only
    // async-signal-safe calls.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let init = unsafe { libc::fork() };
    if init < 0 {
        return Err(last_err(b"pent: fork for the PID namespace failed\n"));
    }
    if init > 0 {
        // The stub is also the graft helper; see `linux_graft.rs`.
        match grafts {
            Some(ctl) => close_inherited_fds(&[read_fd.min(ctl), read_fd.max(ctl)]),
            None => close_inherited_fds(&[read_fd]),
        }
        supervise_outer(init, read_fd, grafts);
    }
    // SAFETY: prctl(2) with integer arguments only. `fork` clears the
    // parent-death signal, so each step sets it again.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0 {
        return Err(last_err(b"pent: prctl(PR_SET_PDEATHSIG) failed\n"));
    }
    // SAFETY: as above.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let command = unsafe { libc::fork() };
    if command < 0 {
        return Err(last_err(b"pent: fork of the command failed\n"));
    }
    if command > 0 {
        close_inherited_fds(&[write_fd]);
        supervise_init(command, write_fd);
    }
    // The command keeps no end of the status pipe.
    // SAFETY: close(2) on descriptors that `pipe2` made.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        libc::close(read_fd);
        libc::close(write_fd);
    }
    // SAFETY: prctl(2) with integer arguments only.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0 {
        return Err(last_err(b"pent: prctl(PR_SET_PDEATHSIG) failed\n"));
    }
    Ok(())
}

/// Mount flags that a bind mount inherits and must keep on a remount.
///
/// A remount that drops a flag of a mount from a less privileged mount
/// namespace fails with EPERM. Async-signal-safe.
fn locked_mount_flags(path: &std::ffi::CStr) -> std::io::Result<libc::c_ulong> {
    let mut st = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `path` is NUL-terminated and `st` is writable. glibc
    // implements statvfs with the statfs system call and the ST_* flags
    // that the kernel returns; it does not allocate.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::statvfs(path.as_ptr(), st.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: statvfs succeeded, so the struct is initialized.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let st = unsafe { st.assume_init() };
    let f = st.f_flag;
    // The `ST_*` values come from the kernel, so they are the same for
    // each C library. `libc` does not give `ST_RELATIME` a name for musl,
    // thus pent writes the values itself and no target is left out.
    const ST_NOSUID: libc::c_ulong = 2;
    const ST_NODEV: libc::c_ulong = 4;
    const ST_NOEXEC: libc::c_ulong = 8;
    const ST_NOATIME: libc::c_ulong = 1024;
    const ST_NODIRATIME: libc::c_ulong = 2048;
    const ST_RELATIME: libc::c_ulong = 4096;
    let pairs: [(libc::c_ulong, libc::c_ulong); 6] = [
        (ST_NOSUID, libc::MS_NOSUID),
        (ST_NODEV, libc::MS_NODEV),
        (ST_NOEXEC, libc::MS_NOEXEC),
        (ST_NOATIME, libc::MS_NOATIME),
        (ST_NODIRATIME, libc::MS_NODIRATIME),
        (ST_RELATIME, libc::MS_RELATIME),
    ];
    Ok(pairs
        .iter()
        .filter(|(st_flag, _)| f & st_flag != 0)
        .fold(0, |acc, (_, ms)| acc | ms))
}

// ── Mount plan ─────────────────────────────────────────────────────────────

/// The access that a private bind gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BindAccess {
    /// The mount keeps the access of the source.
    ReadWrite,
    /// A remount makes the mount read-only.
    ReadOnly,
}

/// What the child does when a private bind fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OnFailure {
    /// The spawn fails.
    Stop,
    /// The child writes a message and continues.
    Warn,
}

/// What the child makes at the mount point of a private bind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BindKind {
    /// Make a directory and bind the source on it.
    Directory,
    /// Make an empty file and bind the source on it.
    File,
    /// Make an empty directory with this mode and bind nothing. This keeps
    /// `TMPDIR` and `XDG_RUNTIME_DIR` usable inside the private tmpfs.
    EmptyDirectory(libc::mode_t),
    /// Make the parent directories only. The program creates the path
    /// itself.
    ParentsOnly,
}

/// One tmpfs that covers a directory of the host.
#[derive(Debug)]
struct PrivateMount {
    /// The mount point.
    target: CString,
    /// The mount data (see [`PrivateDir::data`]).
    data: &'static CStr,
}

/// The modes that the child sets on a mount point and on the directories
/// above it, whatever the umask of the parent is.
#[derive(Debug, Clone, Copy)]
struct ForcedMode {
    /// The mode of each directory of [`PrivateBind::parents`].
    dir: libc::mode_t,
    /// The mode of the mount point itself.
    file: libc::mode_t,
}

/// One mount that the child makes after the private tmpfs mounts.
///
/// The child opens an `O_PATH` descriptor of the source **before** the tmpfs
/// mounts hide it, and binds from `/proc/self/fd/<n>` afterwards. This is the
/// method of bubblewrap.
#[derive(Debug)]
struct PrivateBind {
    /// The source of the mount.
    source: CString,
    /// The descriptor of the source. The parent only makes the slot; the
    /// child opens the descriptor and stores it here.
    source_fd: AtomicI32,
    /// The mount point.
    target: CString,
    /// The directories to make before the mount point, outermost first.
    parents: Vec<CString>,
    /// What the child makes at the mount point.
    kind: BindKind,
    /// The access that the mount gives.
    access: BindAccess,
    /// What the child does when the mount fails.
    on_failure: OnFailure,
    /// The modes that the child sets on the mount point and on the
    /// directories above it. `None` keeps the mode of `mkdir(2)` and of
    /// `open(2)`, which the umask can make narrower. Only the `resolv.conf`
    /// of the proxy sets this field.
    forced_mode: Option<ForcedMode>,
}

/// The length of a machine identifier: 32 hexadecimal digits and a newline.
const MACHINE_ID_LEN: usize = 33;

/// The mask over `/etc/machine-id`.
///
/// The child sees a random identifier for each run, read-only. A program
/// that needs a machine identifier (a D-Bus client, a library of systemd)
/// keeps working, and the identifier neither names the machine nor links
/// two runs.
///
/// The child writes the file in a small tmpfs on `stage`, binds the file
/// over `target`, and then detaches the tmpfs and removes `stage`. The bind
/// keeps the file, and no path of the child shows the stage.
#[derive(Debug)]
struct MachineIdMask {
    /// The files that the mask covers: the canonical path of each file of
    /// [`MACHINE_ID_PATHS`] that exists.
    targets: Vec<CString>,
    /// The mount point of the stage, inside a private tmpfs of the child.
    stage: CString,
    /// The file in the stage.
    file: CString,
    /// The identifier and its newline.
    content: [u8; MACHINE_ID_LEN],
}

/// Return the text of a machine identifier from 16 random bytes.
///
/// The text has the form of the systemd format: 32 lowercase hexadecimal
/// digits, a newline, and the bits of a version 4 UUID, as
/// `systemd-machine-id-setup` makes them.
fn machine_id_text(mut bytes: [u8; 16]) -> [u8; MACHINE_ID_LEN] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    if let Some(b) = bytes.get_mut(6) {
        *b = (*b & 0x0f) | 0x40;
    }
    if let Some(b) = bytes.get_mut(8) {
        *b = (*b & 0x3f) | 0x80;
    }
    // A nibble is below 16, so the lookup never misses.
    let hex = |nibble: u8| HEX.get(usize::from(nibble)).copied().unwrap_or(b'0');
    let mut text = [b'\n'; MACHINE_ID_LEN];
    let (pairs, _newline) = text.as_chunks_mut::<2>();
    for ([high, low], byte) in pairs.iter_mut().zip(bytes) {
        *high = hex(byte >> 4);
        *low = hex(byte & 0x0f);
    }
    text
}

/// Return 16 bytes from the random source of the kernel, or `None` when
/// `getrandom(2)` fails.
fn random_bytes() -> Option<[u8; 16]> {
    let mut bytes = [0u8; 16];
    // SAFETY: getrandom(2) writes at most `bytes.len()` bytes into the
    // buffer. A request of 16 bytes is never short after the pool is ready,
    // and the length check below catches a short read anyway.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ret = unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), 0) };
    (usize::try_from(ret).ok() == Some(bytes.len())).then_some(bytes)
}

/// Return the canonical path of each file of `paths` that exists as a
/// regular file and that no private tmpfs hides, without duplicates (on
/// most hosts the copy of D-Bus is a link to `/etc/machine-id`).
fn machine_id_targets(paths: &[&Path], private: &PrivatePlan) -> Vec<PathBuf> {
    let mut targets: Vec<PathBuf> = Vec::new();
    for path in paths {
        let Ok(real) = std::fs::canonicalize(path) else {
            continue;
        };
        if real.is_file() && !private.hides(&real) && !targets.contains(&real) {
            targets.push(real);
        }
    }
    targets
}

/// Plan the mask over the files of [`MACHINE_ID_PATHS`].
///
/// `None` when the host has none of them, or when a private tmpfs hides
/// them already. `Some(Err(paths))` when the child cannot write a random
/// identifier (no private tmpfs for the stage, or no random bytes): the
/// child then hides each file with an empty one, so the protection never
/// goes in silence.
fn plan_machine_id(private: &PrivatePlan) -> Option<Result<MachineIdMask, Vec<PathBuf>>> {
    let paths: Vec<&Path> = MACHINE_ID_PATHS.iter().map(Path::new).collect();
    let real = machine_id_targets(&paths, private);
    if real.is_empty() {
        return None;
    }
    let Some(targets) = real
        .iter()
        .map(|p| to_cstring(p))
        .collect::<Option<Vec<_>>>()
    else {
        return Some(Err(real));
    };
    let stage_dir = private
        .covered
        .first()
        .map(|root| root.join(".pent-machine-id"));
    let (Some(stage_dir), Some(bytes)) = (stage_dir, random_bytes()) else {
        return Some(Err(real));
    };
    let (Some(stage), Some(file)) = (
        to_cstring(&stage_dir),
        to_cstring(&stage_dir.join("machine-id")),
    ) else {
        return Some(Err(real));
    };
    Some(Ok(MachineIdMask {
        targets,
        stage,
        file,
        content: machine_id_text(bytes),
    }))
}

impl MachineIdMask {
    /// Write the identifier and bind it over each target. Async-signal-safe.
    ///
    /// # Errors
    /// Returns the OS error of the stage, of the file or of a mount.
    fn apply(&self) -> std::io::Result<()> {
        mkdir_if_missing(&self.stage, 0o700)?;
        // SAFETY: mount(2) with NUL-terminated strings that the parent
        // prepared.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe {
            libc::mount(
                c"tmpfs".as_ptr(),
                self.stage.as_ptr(),
                c"tmpfs".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                c"size=4k,mode=0700".as_ptr().cast(),
            )
        };
        if ret != 0 {
            return Err(last_err(b"pent: cannot make the stage of the machine-id\n"));
        }
        // SAFETY: open(2) with a NUL-terminated string that the parent
        // prepared. The file is new in the empty tmpfs of the stage.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let fd = unsafe {
            libc::open(
                self.file.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_CLOEXEC,
                0o444,
            )
        };
        if fd < 0 {
            return Err(last_err(b"pent: cannot make the machine-id of the run\n"));
        }
        let written = write_all_fd(fd, &self.content);
        // SAFETY: `fd` is the descriptor that this function opened.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::close(fd) };
        written?;
        for target in &self.targets {
            bind_readonly(&self.file, target, 0)?;
        }
        // The bind holds the file, so the stage can go. A stage that stays
        // shows only an empty directory, thus a failure is not fatal.
        // SAFETY: umount2(2) and rmdir(2) with a NUL-terminated string that
        // the parent prepared.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let gone = unsafe {
            libc::umount2(self.stage.as_ptr(), libc::MNT_DETACH) == 0
                && libc::rmdir(self.stage.as_ptr()) == 0
        };
        if !gone {
            write_stderr_static(b"pent: cannot remove the stage of the machine-id\n");
        }
        Ok(())
    }
}

/// The private mounts that the child makes before Landlock applies.
#[derive(Debug, Default)]
struct MountPlan {
    /// Make the mount tree private (only in a new mount namespace).
    make_private: bool,
    /// Mount a new `proc` on `/proc`. This needs a new PID namespace, and
    /// it then shows only the processes of the sandbox.
    private_proc: bool,
    /// Empty tmpfs mounts over the directories of [`PRIVATE_DIRS`].
    private_dirs: Vec<PrivateMount>,
    /// The mounts that restore what the session needs inside the private
    /// tmpfs mounts, and the `resolv.conf` of the proxy.
    private_binds: Vec<PrivateBind>,
    /// Directories to bind-mount onto themselves, so that no rename and no
    /// removal replaces them: the git directories of [`crate::linux_git`].
    pins: Vec<CString>,
    /// Paths to bind-mount read-only onto themselves (`<workspace>/.pent`,
    /// the config and the hooks of a git directory).
    readonly: Vec<CString>,
    /// Directories to hide with an empty tmpfs. Only a directory that no
    /// private tmpfs already hides is in this list.
    mask_dirs: Vec<CString>,
    /// Socket files to hide with a bind mount of `/dev/null`.
    mask_files: Vec<CString>,
    /// The random identifier over `/etc/machine-id`.
    machine_id: Option<MachineIdMask>,
    /// Directories to hide with an empty, read-only tmpfs: the config and
    /// the state directory of pent. A write there fails with EROFS.
    guard_dirs: Vec<CString>,
}

fn to_cstring(path: &Path) -> Option<CString> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(path.as_os_str().as_bytes()).ok()
}

/// Return true if the configuration names `mask` or a path inside it.
///
/// A grant on an ancestor (for example the traversal grant on `/`) does not
/// count: the user must name the hidden path itself.
#[must_use]
pub(crate) fn is_explicitly_allowed(mask: &Path, configured: &[PathBuf]) -> bool {
    configured.iter().any(|p| p.starts_with(mask))
}

/// Return all paths that the configuration names explicitly.
///
/// The Unix socket list is in the result: a socket that the profile names
/// must not get a mask of `/dev/null`, because a program reads the kind
/// of the file before it connects (finding CT-4 in
/// `docs/security/containment.md`).
fn configured_paths(config: &SandboxConfig) -> Vec<PathBuf> {
    let (traversal, read, execute, rw) = config.paths.expand_paths();
    let mut v: Vec<PathBuf> = traversal
        .into_iter()
        .chain(read)
        .chain(execute)
        .chain(rw)
        .map(|(p, _)| p)
        .collect();
    v.extend(config.mounts.iter().map(|m| m.path.clone()));
    v.extend(config.unix_sockets.iter().cloned());
    v.extend(config.workspace.iter().cloned());
    v.push(config.cwd.clone());
    v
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
struct PrivatePlan {
    /// The tmpfs mounts that cover the directories of the host.
    mounts: Vec<PrivateMount>,
    /// The mounts that restore what the session needs inside them.
    binds: Vec<PrivateBind>,
    /// The directories that the tmpfs mounts cover.
    covered: Vec<PathBuf>,
    /// The paths that stay reachable inside the covered directories.
    visible: Vec<PathBuf>,
}

impl PrivatePlan {
    /// Return true when a tmpfs of the plan hides `path`.
    fn hides(&self, path: &Path) -> bool {
        self.covered.iter().any(|c| path.starts_with(c))
            && !self.visible.iter().any(|v| path.starts_with(v))
    }
}

/// Return the directories to make before the mount point `target`, from the
/// outermost to the innermost. The list stops below `root`: the tmpfs itself
/// gives the root.
fn mount_point_parents(target: &Path, root: &Path) -> Vec<CString> {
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
fn plan_private_dirs(
    config: &SandboxConfig,
    path_dirs: &[PathBuf],
    extra: &[PathBuf],
    uid: libc::uid_t,
) -> PrivatePlan {
    let mut plan = PrivatePlan::default();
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
    plan
}

/// The path that the C library reads to find the resolver.
const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";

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
fn resolv_link_target(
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
fn resolv_mount_point() -> Option<PathBuf> {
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
fn resolv_bind(source: &Path, target: &Path, covered: &[PathBuf]) -> Option<PrivateBind> {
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

/// Compute the directories and socket files to hide.
fn mask_targets(config: &SandboxConfig, uid: libc::uid_t) -> (Vec<PathBuf>, Vec<PathBuf>) {
    use std::os::unix::fs::FileTypeExt;
    let configured = configured_paths(config);
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut runtime_dirs = vec![PathBuf::from(format!("/run/user/{uid}"))];
    if let Some(xdg) = config.env.get("XDG_RUNTIME_DIR") {
        runtime_dirs.push(PathBuf::from(xdg));
    }
    for d in runtime_dirs {
        let Ok(real) = std::fs::canonicalize(&d) else {
            continue;
        };
        if real != Path::new("/")
            && real.is_dir()
            && !is_explicitly_allowed(&d, &configured)
            && !is_explicitly_allowed(&real, &configured)
            && !dirs.contains(&real)
        {
            dirs.push(real);
        }
    }
    let mut files: Vec<PathBuf> = Vec::new();
    let resolvers: &[&str] = if config.network == NetworkMode::Unrestricted {
        &[]
    } else {
        RESOLVER_SOCKETS
    };
    let candidates: Vec<PathBuf> = ESCAPE_SOCKETS
        .iter()
        .chain(resolvers)
        .map(PathBuf::from)
        .chain(home_agent_sockets(config))
        .collect();
    for p in &candidates {
        let Ok(real) = std::fs::canonicalize(p) else {
            continue;
        };
        let is_socket = std::fs::symlink_metadata(&real).is_ok_and(|m| m.file_type().is_socket());
        if is_socket
            && !is_explicitly_allowed(p, &configured)
            && !is_explicitly_allowed(&real, &configured)
            && !dirs.iter().any(|d| real.starts_with(d))
            && !files.contains(&real)
        {
            files.push(real);
        }
    }
    (dirs, files)
}

/// Return the config and the state directory of pent that exist, in their
/// canonical form.
fn pent_file_dirs() -> Vec<PathBuf> {
    pent_settings::PentDirs::from_env().map_or_else(Vec::new, |dirs| {
        [dirs.config, dirs.state]
            .into_iter()
            .filter_map(|p| std::fs::canonicalize(p).ok())
            .filter(|p| p.is_dir())
            .collect()
    })
}

/// Return the home directory of the child (see
/// [`pent_settings::child_home`]).
fn child_home(config: &SandboxConfig) -> Option<PathBuf> {
    pent_settings::child_home(config.env.get("HOME").map(String::as_str), &config.cwd)
}

/// Return the agent sockets of [`HOME_AGENT_SOCKETS`] that exist in the home
/// directory of the child.
fn home_agent_sockets(config: &SandboxConfig) -> Vec<PathBuf> {
    let Some(home) = child_home(config) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for (dir, prefix) in HOME_AGENT_SOCKETS {
        let Ok(entries) = std::fs::read_dir(home.join(dir)) else {
            continue;
        };
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with(prefix) {
                found.push(entry.path());
            }
        }
    }
    found
}

/// The length of the longest `/proc/self/fd/<n>` path.
const FD_PATH_LEN: usize = 32;

/// Write `/proc/self/fd/<fd>` into `buf` and return it.
///
/// A bind mount of a source that a tmpfs now hides goes through this path.
/// Async-signal-safe: the function makes no allocation.
fn fd_path(fd: libc::c_int, buf: &mut [u8; FD_PATH_LEN]) -> Option<&CStr> {
    const PREFIX: &[u8] = b"/proc/self/fd/";
    let mut value = usize::try_from(fd).ok()?;
    let mut digits = [0u8; 10];
    let mut count = 0usize;
    loop {
        let digit = u8::try_from(value % 10).ok()?;
        *digits.get_mut(count)? = b'0' + digit;
        count = count.checked_add(1)?;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    let end = PREFIX.len().checked_add(count)?;
    buf.get_mut(..PREFIX.len())?.copy_from_slice(PREFIX);
    for (slot, digit) in buf
        .get_mut(PREFIX.len()..end)?
        .iter_mut()
        .zip(digits.iter().take(count).rev())
    {
        *slot = *digit;
    }
    *buf.get_mut(end)? = 0;
    CStr::from_bytes_with_nul(buf.get(..end.checked_add(1)?)?).ok()
}

/// Where a mount point comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MountPoint {
    /// The child made the path itself, inside a private tmpfs.
    Made,
    /// The path was there already. It belongs to the host, so the child
    /// does not change its mode.
    Found,
}

/// Make the directory `path` with `mode`. A directory that exists already is
/// not an error. Async-signal-safe.
///
/// # Errors
/// Returns the OS error of `mkdir(2)`.
fn mkdir_if_missing(path: &CStr, mode: libc::mode_t) -> std::io::Result<MountPoint> {
    // SAFETY: mkdir(2) with a NUL-terminated string that the parent
    // prepared.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::mkdir(path.as_ptr(), mode) } == 0 {
        return Ok(MountPoint::Made);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EEXIST) {
        return Ok(MountPoint::Found);
    }
    write_stderr_static(b"pent: cannot make a directory for a private mount\n");
    Err(err)
}

/// Set the mode of `path`. Async-signal-safe.
///
/// `mkdir(2)` and `open(2)` take the umask of the process away from the mode
/// of a new file, so a mount point that every program of the child must
/// reach needs this call too. The caller uses it only on a path that the
/// child made itself: the mode of a path of the host stays as it is.
///
/// # Errors
/// Returns the OS error of `chmod(2)`.
fn chmod_path(path: &CStr, mode: libc::mode_t) -> std::io::Result<()> {
    // SAFETY: chmod(2) with a NUL-terminated string that the parent
    // prepared.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::chmod(path.as_ptr(), mode) } == 0 {
        return Ok(());
    }
    Err(last_err(
        b"pent: cannot set the mode of a private mount point\n",
    ))
}

/// Make an empty file at `path`. A file that exists already is not an error.
/// Async-signal-safe.
///
/// # Errors
/// Returns the OS error of `open(2)`.
fn create_if_missing(path: &CStr) -> std::io::Result<MountPoint> {
    // SAFETY: open(2) with a NUL-terminated string that the parent
    // prepared. O_EXCL keeps an existing file as it is.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
            libc::c_int::from(0o600),
        )
    };
    if fd >= 0 {
        // SAFETY: `fd` is the descriptor that this function opened.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::close(fd) };
        return Ok(MountPoint::Made);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EEXIST) {
        return Ok(MountPoint::Found);
    }
    write_stderr_static(b"pent: cannot make a file for a private mount\n");
    Err(err)
}

impl PrivateBind {
    /// Open an `O_PATH` descriptor of the source. The child calls this
    /// before the tmpfs mounts hide the source. Async-signal-safe.
    fn open_source(&self) {
        if matches!(
            self.kind,
            BindKind::EmptyDirectory(_) | BindKind::ParentsOnly
        ) {
            return;
        }
        // SAFETY: open(2) with a NUL-terminated string that the parent
        // prepared. O_PATH opens the inode only; it reads nothing.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let fd = unsafe { libc::open(self.source.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        self.source_fd.store(fd, Ordering::Relaxed);
    }

    /// Make the mount point and the mount. Async-signal-safe.
    ///
    /// # Errors
    /// Returns the OS error of the directory, the file or the mount.
    fn apply(&self) -> std::io::Result<()> {
        for parent in &self.parents {
            let point = mkdir_if_missing(parent, 0o755)?;
            // The child sets the mode only on a directory that it made in
            // its own tmpfs. A directory of the host keeps its mode, and
            // the child often cannot change it anyway.
            if let (Some(mode), MountPoint::Made) = (self.forced_mode, point) {
                chmod_path(parent, mode.dir)?;
            }
        }
        let point = match self.kind {
            BindKind::ParentsOnly => return Ok(()),
            BindKind::EmptyDirectory(mode) => {
                mkdir_if_missing(&self.target, mode)?;
                return Ok(());
            }
            BindKind::Directory => mkdir_if_missing(&self.target, 0o755)?,
            BindKind::File => create_if_missing(&self.target)?,
        };
        if let (Some(mode), MountPoint::Made) = (self.forced_mode, point) {
            chmod_path(&self.target, mode.file)?;
        }
        let mut buf = [0u8; FD_PATH_LEN];
        let Some(source) = fd_path(self.source_fd.load(Ordering::Relaxed), &mut buf) else {
            write_stderr_static(b"pent: a private mount source is not open\n");
            return Err(std::io::Error::from_raw_os_error(libc::EBADF));
        };
        if self.access == BindAccess::ReadOnly {
            return bind_readonly(source, &self.target, 0);
        }
        // SAFETY: mount(2) with NUL-terminated strings. The source is the
        // descriptor that `open_source` opened.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe {
            libc::mount(
                source.as_ptr(),
                self.target.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND | libc::MS_REC,
                std::ptr::null(),
            )
        };
        if ret != 0 {
            return Err(last_err(b"pent: a private bind mount failed\n"));
        }
        Ok(())
    }
}

impl MountPlan {
    /// Open an `O_PATH` descriptor of each private bind source, before the
    /// tmpfs mounts hide them. Async-signal-safe.
    fn open_private_sources(&self) {
        for bind in &self.private_binds {
            bind.open_source();
        }
    }

    /// Cover each private directory with an empty tmpfs, then make the
    /// mounts that restore what the session needs. Async-signal-safe.
    ///
    /// # Errors
    /// A failure of a tmpfs mount is fatal, and so is a failure of a bind
    /// with [`OnFailure::Stop`].
    fn apply_private_dirs(&self) -> std::io::Result<()> {
        for mount in &self.private_dirs {
            // SAFETY: mount(2) with NUL-terminated strings that the parent
            // prepared.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let ret = unsafe {
                libc::mount(
                    c"tmpfs".as_ptr(),
                    mount.target.as_ptr(),
                    c"tmpfs".as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV,
                    mount.data.as_ptr().cast(),
                )
            };
            if ret != 0 {
                return Err(last_err(
                    b"pent: cannot make a private temporary directory\n",
                ));
            }
        }
        for bind in &self.private_binds {
            if let Err(err) = bind.apply() {
                match bind.on_failure {
                    OnFailure::Stop => return Err(err),
                    OnFailure::Warn => {
                        write_stderr_static(b"pent: an optional private mount failed\n");
                    }
                }
            }
        }
        Ok(())
    }

    /// Make the private mounts. Async-signal-safe.
    ///
    /// # Errors
    /// A failure to make the tree private, to make a path read-only or to
    /// hide a path is fatal. A failure of the `resolv.conf` mount is only
    /// reported.
    fn apply(&self) -> std::io::Result<()> {
        if !self.make_private {
            return Ok(());
        }
        // The sources must be open before a tmpfs hides them.
        self.open_private_sources();
        // After unshare(CLONE_NEWNS) in a user namespace, inherited mounts
        // are slaves. Make the tree private before new mounts, so that no
        // mount propagates to the host.
        // SAFETY: mount(2) with static NUL-terminated strings.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe {
            libc::mount(
                c"none".as_ptr(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            )
        };
        if ret != 0 {
            return Err(last_err(b"pent: mount --make-rprivate / failed\n"));
        }

        if self.private_proc {
            // A new `proc` shows only the processes of the PID namespace of
            // the process that mounts it. The mount comes before the
            // private directories: their bind mounts go through
            // `/proc/self/fd`.
            // SAFETY: mount(2) with static NUL-terminated strings.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let ret = unsafe {
                libc::mount(
                    c"proc".as_ptr(),
                    c"/proc".as_ptr(),
                    c"proc".as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    std::ptr::null(),
                )
            };
            if ret != 0 {
                return Err(last_err(b"pent: cannot mount a private /proc\n"));
            }
        }

        // The private temporary and runtime directories, and the mounts
        // that restore what the session needs in them (the `resolv.conf` of
        // the proxy among them).
        self.apply_private_dirs()?;

        // The pins first: a bind of a directory onto itself takes the
        // mounts below it along, but a later pin would cover the read-only
        // mounts inside it.
        for dir in &self.pins {
            // SAFETY: mount(2) with NUL-terminated strings that the parent
            // prepared.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let ret = unsafe {
                libc::mount(
                    dir.as_ptr(),
                    dir.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND | libc::MS_REC,
                    std::ptr::null(),
                )
            };
            if ret != 0 {
                return Err(last_err(b"pent: cannot pin a git directory\n"));
            }
        }

        for path in &self.readonly {
            bind_readonly(path, path, libc::MS_REC)?;
        }

        for dir in &self.mask_dirs {
            // SAFETY: mount(2) with NUL-terminated strings.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let ret = unsafe {
                libc::mount(
                    c"tmpfs".as_ptr(),
                    dir.as_ptr(),
                    c"tmpfs".as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    c"size=16k,mode=0700".as_ptr().cast(),
                )
            };
            if ret != 0 {
                return Err(last_err(b"pent: cannot hide a directory with a tmpfs\n"));
            }
        }

        for file in &self.mask_files {
            // SAFETY: mount(2) with NUL-terminated strings.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let ret = unsafe {
                libc::mount(
                    c"/dev/null".as_ptr(),
                    file.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                )
            };
            if ret != 0 {
                return Err(last_err(b"pent: cannot hide a container socket\n"));
            }
        }

        if let Some(mask) = &self.machine_id {
            mask.apply()?;
        }

        // The directories of pent. The read-only bind mounts above come
        // first, so a mask can be on a path below a read-only directory.
        for dir in &self.guard_dirs {
            // SAFETY: mount(2) with NUL-terminated strings.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let ret = unsafe {
                libc::mount(
                    c"tmpfs".as_ptr(),
                    dir.as_ptr(),
                    c"tmpfs".as_ptr(),
                    libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    c"size=4k,mode=0700".as_ptr().cast(),
                )
            };
            if ret != 0 {
                return Err(last_err(b"pent: cannot hide a directory of pent\n"));
            }
        }
        Ok(())
    }
}

/// Bind-mount `src` on `dst` and make the new mount read-only. `extra` adds
/// flags to the bind (for example `MS_REC`). Async-signal-safe.
///
/// # Errors
/// Returns the OS error of the mount or of the remount.
fn bind_readonly(
    src: &std::ffi::CStr,
    dst: &std::ffi::CStr,
    extra: libc::c_ulong,
) -> std::io::Result<()> {
    // SAFETY: mount(2) with NUL-terminated strings that the parent prepared.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ret = unsafe {
        libc::mount(
            src.as_ptr(),
            dst.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | extra,
            std::ptr::null(),
        )
    };
    if ret != 0 {
        return Err(last_err(b"pent: a read-only bind mount failed\n"));
    }
    let locked =
        locked_mount_flags(dst).map_err(|_| last_err(b"pent: statfs of a bind mount failed\n"))?;
    // SAFETY: as above.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ret = unsafe {
        libc::mount(
            std::ptr::null(),
            dst.as_ptr(),
            std::ptr::null(),
            libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY | locked,
            std::ptr::null(),
        )
    };
    if ret != 0 {
        return Err(last_err(b"pent: a read-only remount failed\n"));
    }
    Ok(())
}

/// Everything that the `pre_exec` hook needs, prepared before `fork`.
struct ChildPlan {
    parent_pid: libc::pid_t,
    unshare_flags: libc::c_int,
    uid_map: Vec<u8>,
    gid_map: Vec<u8>,
    /// `ProxyOnly`: make the proxy listeners and send them to the parent.
    proxy_sockets: Option<crate::linux_proxynet::ProxySocketsChild>,
    mounts: MountPlan,
    cwd: Option<CString>,
    bring_up_lo: bool,
    /// Set `PR_SET_NO_NEW_PRIVS` and install the TIOCSTI filter.
    no_new_privs: bool,
    /// `None` when enforcement is off (`--no-sandbox`).
    ruleset: Option<PreparedRuleset>,
    /// The seccomp supervisor: the control of the Unix sockets and of the
    /// loopback.
    recorder: Option<crate::linux_watch::RecorderChild>,
    /// The FUSE areas and the socket of the graft helper.
    files: Option<crate::linux_graft::FileAreasChild>,
    /// What the sandbox does with an orphan of the command.
    orphans: Orphans,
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
    fn run(&self) -> std::io::Result<()> {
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

/// Add the proxy variables to the environment of the child.
fn proxy_env(
    env: &std::collections::HashMap<String, String>,
    addr: std::net::SocketAddr,
) -> std::collections::HashMap<String, String> {
    let http_url = format!("http://{addr}");
    // socks5h = hostname resolved by the proxy, so the sandboxed process
    // never calls getaddrinfo for external hosts — DNS stays on the proxy side.
    let socks_url = format!("socks5h://{addr}");
    let no_proxy = "localhost,127.0.0.1,::1";
    let mut e = env.clone();
    e.insert("HTTP_PROXY".to_string(), http_url.clone());
    e.insert("HTTPS_PROXY".to_string(), http_url.clone());
    e.insert("http_proxy".to_string(), http_url.clone());
    e.insert("https_proxy".to_string(), http_url);
    e.insert("ALL_PROXY".to_string(), socks_url.clone());
    e.insert("all_proxy".to_string(), socks_url.clone());
    e.insert("GRPC_PROXY".to_string(), socks_url.clone());
    e.insert("grpc_proxy".to_string(), socks_url);
    e.insert("NO_PROXY".to_string(), no_proxy.to_string());
    e.insert("no_proxy".to_string(), no_proxy.to_string());
    // Route git-over-SSH through the SOCKS5 proxy (nc -X 5 = SOCKS5).
    e.insert(
        "GIT_SSH_COMMAND".to_string(),
        format!("ssh -o ProxyCommand='nc -X 5 -x {addr} %h %p'"),
    );
    // Signal to the sandboxed process that it is running inside a proxy sandbox.
    // Claude Code checks this flag to activate its own proxy-aware networking.
    e.insert("SANDBOX_RUNTIME".to_string(), "1".to_string());
    e
}

/// Spawn command with Landlock sandbox using `pre_exec`.
///
/// The child gets `PR_SET_PDEATHSIG(SIGKILL)`. Call this function on a thread
/// that lives as long as the child: the signal fires when the forking thread
/// exits.
///
/// # Returns
/// `(child_handle, proxy_listeners)`.
///
/// # Errors
/// * `SandboxUnavailable` - If Landlock unavailable
/// * `NetworkSetupFailed` - If the proxy listeners do not arrive
/// * `SpawnFailed` - If spawn fails
///
/// Only the tests use this form; the crate calls [`spawn_linux`].
#[cfg(test)]
pub fn spawn_with_landlock(
    config: &SandboxConfig,
    cmd: &str,
    args: &[String],
    env: &std::collections::HashMap<String, String>,
    path_dirs: &[PathBuf],
) -> Result<
    (
        std::process::Child,
        Option<super::linux_proxynet::ProxyListeners>,
    ),
    SandboxError,
> {
    let spawned = spawn_linux(config, cmd, args, env, path_dirs)?;
    Ok((spawned.child, spawned.proxy_listeners))
}

/// The result of [`spawn_linux`].
pub(crate) struct Spawned {
    /// The child process.
    pub child: std::process::Child,
    /// The proxy listeners that the child made for `ProxyOnly`.
    pub proxy_listeners: Option<super::linux_proxynet::ProxyListeners>,
    /// The events of the run, when a decider is set.
    pub events: Option<std::sync::mpsc::Receiver<pent_rules::WatchEvent>>,
    /// The FUSE areas and the graft helper (with `config.file_areas`).
    // `pent run` only drops it after the spawn; the tests graft through it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub files: Option<crate::linux_graft::FileAreas>,
}

/// Spawn `cmd` in the sandbox.
///
/// The child gets `PR_SET_PDEATHSIG(SIGKILL)`. Call this function on a thread
/// that lives as long as the child.
///
/// # Errors
/// * `SandboxUnavailable` - If Landlock is unavailable
/// * `NetworkSetupFailed` - If the proxy listeners do not arrive
/// * `SpawnFailed` - If the spawn or the supervisor setup fails
#[allow(clippy::too_many_lines)]
pub(crate) fn spawn_linux(
    config: &SandboxConfig,
    cmd: &str,
    args: &[String],
    env: &std::collections::HashMap<String, String>,
    path_dirs: &[PathBuf],
) -> Result<Spawned, SandboxError> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let enforce = !config.no_enforcement;

    // The FUSE areas (step 5.3). Landlock gives all rights on each FUSE
    // root, and the FUSE server applies the grants instead. The server
    // writes each file in place.
    let areas: Vec<PathBuf> = if enforce {
        match &config.file_areas {
            crate::FuseAreas::OutsideBase => default_fuse_areas(child_home(config).as_deref()),
            crate::FuseAreas::Listed(list) => list.clone(),
        }
    } else {
        Vec::new()
    };

    // The files below `/sys` of the base, read one time for this spawn.
    let read_files = base_read_files();
    let pid = std::process::id();

    // ProxyOnly: the child makes the proxy listeners in its network namespace
    // and sends them over a socket pair. It resolves names through the proxy
    // DNS on 127.0.0.1:53.
    let is_proxy = matches!(config.network, NetworkMode::ProxyOnly { .. });
    let proxy_sockets = if is_proxy {
        Some(super::linux_proxynet::ProxySocketsSetup::new()?)
    } else {
        None
    };
    // The `resolv.conf` of the proxy, and the path at which the child must
    // find it. The parent reads the symbolic link chain of
    // `/etc/resolv.conf` here, before the tmpfs of the child hides the
    // target of the link. The Landlock rules need the path too, so this
    // comes before the ruleset.
    let resolv_src: Option<PathBuf> = if is_proxy {
        Some(super::linux_proxynet::resolv_conf()?)
    } else {
        None
    };
    let resolv_dst: Option<PathBuf> = if is_proxy { resolv_mount_point() } else { None };

    // Landlock ruleset: created in the parent, rules applied in the child.
    let ruleset = if enforce {
        let mut rs = PreparedRuleset::create()?;
        add_ruleset_rules(
            &mut rs,
            config,
            path_dirs,
            &read_files,
            resolv_dst.as_deref(),
        );
        // One rule with all rights on each FUSE root. The child opens the
        // path after the FUSE mounts, so the rule binds to the FUSE root
        // and covers each graft and each new inode below it.
        for area in &areas {
            rs.add_rule(area, access::ALL);
        }
        Some(rs)
    } else {
        None
    };
    // The grants that the FUSE server applies: the same rules, without the
    // rules of the FUSE roots.
    let fuse_policy = if areas.is_empty() {
        None
    } else {
        let mut policy = AccessPolicy::for_fuse();
        add_ruleset_rules(
            &mut policy,
            config,
            path_dirs,
            &read_files,
            resolv_dst.as_deref(),
        );
        Some(std::sync::Arc::new(policy))
    };

    // Namespaces.
    let net_flag = match config.network {
        NetworkMode::Unrestricted => 0,
        _ => libc::CLONE_NEWNET,
    };
    // A new PID namespace hides the processes of the host, so the child
    // cannot read `/proc/<pid>/cmdline` of another process of the user.
    //
    // The namespace needs the private `proc` mount: a child in a new PID
    // namespace with the `/proc` of the host sees the PIDs of another
    // namespace, which confuses each tool that reads it. Thus the two go
    // together, and the probe answers before the `unshare`. In a container
    // the kernel refuses the mount, and pent then runs the command without
    // the protection and names what the command can see; see
    // [`ProcIsolation`].
    let pid_flag = pid_namespace_flag(
        if enforce {
            PidNamespace::Wanted
        } else {
            PidNamespace::NotWanted
        },
        isolation_for_spawn(),
    );
    let unshare_flags = if enforce {
        libc::CLONE_NEWUSER | libc::CLONE_NEWNS | net_flag | pid_flag
    } else if net_flag != 0 {
        let ns = if is_proxy { libc::CLONE_NEWNS } else { 0 };
        libc::CLONE_NEWUSER | net_flag | ns
    } else {
        0
    };
    let has_mntns = unshare_flags & libc::CLONE_NEWNS != 0;

    // SAFETY: getuid/getgid have no preconditions.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };

    let mut mounts = MountPlan {
        make_private: has_mntns,
        private_proc: pid_flag != 0,
        ..MountPlan::default()
    };
    // The private temporary and runtime directories. An area below a
    // private directory (the home directory of a test) comes back before
    // FUSE covers it, because a mount needs a target that exists.
    let mut private = if enforce {
        plan_private_dirs(config, path_dirs, &areas, uid)
    } else {
        PrivatePlan::default()
    };
    mounts.private_dirs = std::mem::take(&mut private.mounts);
    mounts.private_binds = std::mem::take(&mut private.binds);
    if let (Some(src), Some(dst)) = (&resolv_src, &resolv_dst) {
        // The mount is read-only: the file is shared with other pent
        // processes.
        mounts
            .private_binds
            .extend(resolv_bind(src, dst, &private.covered));
    }
    // A path that a private tmpfs already hides needs no mask, and a mask
    // on a path that the tmpfs removed would fail.
    let (mask_dirs, mask_files) = mask_targets(config, uid);
    // The runtime directory of pent holds `pentd.sock`. A profile that names
    // a parent of it (for example `/run/user/<uid>`) binds it back, and the
    // program has the same user ID, so `SO_PEERCRED` would let it answer
    // its own questions. The mask hides the directory always, also when a
    // profile names it: no answer opens the files of pent. Pent makes the
    // directory first, because a pentd that starts after the sandbox would
    // put its socket in a directory with no mask. A directory that `ensure`
    // refuses gets no mask, but pentd refuses it too, so no socket appears
    // there.
    let runtime_dir = pent_settings::RuntimeDir::from_env();
    if let Err(e) = runtime_dir.ensure() {
        tracing::debug!("the runtime directory of pent is not usable: {e}");
    }
    let runtime_mask: Option<PathBuf> = std::fs::canonicalize(runtime_dir.path()).ok();
    let mask_dirs: Vec<PathBuf> = mask_dirs
        .into_iter()
        .filter(|p| !private.hides(p))
        .collect();
    let mask_files: Vec<PathBuf> = mask_files
        .into_iter()
        .filter(|p| !private.hides(p))
        .collect();
    if let Some(runtime) = &runtime_mask {
        // A mask of a parent hides it already; a second mask inside it
        // would fail.
        let covered = mask_dirs.iter().any(|d| runtime.starts_with(d));
        if enforce && !covered && !private.hides(runtime) {
            mounts.mask_dirs.extend(to_cstring(runtime));
        }
    }
    if enforce {
        // `.pent` of the working directory and of the workspace is
        // read-only, also when a flag or a rule gives write access to its
        // parent.
        let mut dot_pents: Vec<PathBuf> = std::iter::once(&config.cwd)
            .chain(&config.workspace)
            .map(|dir| dir.join(".pent"))
            .filter(|p| p.exists())
            .collect();
        dot_pents.dedup();
        mounts
            .readonly
            .extend(dot_pents.iter().filter_map(|p| to_cstring(p)));
        // The git directory of the working directory and of the workspace
        // (SEC-5): `git` on the host runs its config and its hooks. A path
        // that a private tmpfs hides is not there for the child.
        let git_from: Vec<&Path> = std::iter::once(config.cwd.as_path())
            .chain(config.workspace.as_deref())
            .collect();
        let git = crate::linux_git::GitGuard::of(&git_from);
        let shown = |p: &&PathBuf| !private.hides(p);
        mounts
            .pins
            .extend(git.pins.iter().filter(shown).filter_map(|p| to_cstring(p)));
        mounts.readonly.extend(
            git.readonly
                .iter()
                .filter(shown)
                .filter(|p| !dot_pents.contains(p))
                .filter_map(|p| to_cstring(p)),
        );
        mounts
            .mask_dirs
            .extend(mask_dirs.iter().filter_map(|p| to_cstring(p)));
        mounts
            .mask_files
            .extend(mask_files.iter().filter_map(|p| to_cstring(p)));
        // The config and the state directory of pent (the rules,
        // `pent.toml`) are the pent class: no flag and no rule opens them,
        // also when a flag gives a parent (`-w=~`). A mask hides each one.
        // A directory that a private tmpfs hides already is not there for
        // the child, and a mount on it would fail.
        for dir in pent_file_dirs() {
            let covered = mask_dirs.iter().any(|d| dir.starts_with(d))
                || runtime_mask.as_ref().is_some_and(|r| dir.starts_with(r));
            if !covered && !private.hides(&dir) {
                mounts.guard_dirs.extend(to_cstring(&dir));
            }
        }
        match plan_machine_id(&private) {
            Some(Ok(mask)) => mounts.machine_id = Some(mask),
            Some(Err(paths)) => mounts
                .mask_files
                .extend(paths.iter().filter_map(|p| to_cstring(p))),
            None => {}
        }
    }

    // The seccomp supervisor. Its thread starts before `spawn`: the child
    // sends the listener file descriptor during `spawn`, and its `execve`
    // waits for an answer from the supervisor.
    //
    // The supervisor controls each `connect(2)` and each send with an
    // address to a Unix socket, and each TCP connection to the loopback.
    // The cost is one notification for each such call of the child.
    // An abstract name belongs to a network namespace. With its own
    // namespace the child reaches only its own names; with
    // `--network unrestricted` it reaches the names of the host.
    let abstract_names = if net_flag == 0 {
        crate::linux_unixconn::AbstractNames::Shared
    } else {
        crate::linux_unixconn::AbstractNames::Private
    };
    let unix_policy = crate::linux_unixconn::UnixPolicy::new(
        &config.unix_sockets,
        abstract_names,
        runtime_mask.as_slice(),
    );
    // A resolver socket reaches the network past the proxy, so the
    // sandbox masks it in its own network namespace. A question for it
    // would offer a way around the proxy, and glibc tries `nscd` on each
    // lookup of a name, so such a connection gets the refusal at once.
    let unix_policy = if net_flag == 0 {
        unix_policy
    } else {
        unix_policy.with_never_ask(RESOLVER_SOCKETS)
    };
    let unix = if enforce {
        crate::linux_unixconn::UnixControl::Enforce(unix_policy)
    } else {
        crate::linux_unixconn::UnixControl::Observe(unix_policy)
    };
    // A TCP connection to the loopback of the host. With its own network
    // namespace the child reaches only the ports that the policy opens,
    // through the supervisor; with `--network unrestricted` it shares the
    // loopback of the host.
    let loopback = if net_flag == 0 {
        crate::linux_loopback::LoopbackControl::Shared
    } else {
        // In proxy mode the child makes the listeners of the proxy and of
        // the DNS server in its namespace (see `linux_proxynet.rs`).
        let pent = if matches!(config.network, NetworkMode::ProxyOnly { .. }) {
            let proxy = crate::linux_proxynet::CHILD_PROXY_PORT;
            vec![
                crate::linux_proxynet::child_proxy_addr(),
                std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, proxy)),
                std::net::SocketAddr::from((
                    std::net::Ipv4Addr::LOCALHOST,
                    crate::linux_proxynet::CHILD_DNS_PORT,
                )),
            ]
        } else {
            Vec::new()
        };
        crate::linux_loopback::LoopbackControl::Private {
            ports: config.localhost.clone(),
            pent,
        }
    };
    let recorder = if enforce || loopback.is_active() {
        Some(crate::linux_watch::start_recorder(
            crate::linux_watch::RecorderPlan {
                unix,
                loopback,
                decider: config.decider.clone(),
            },
        )?)
    } else {
        None
    };

    // The FUSE areas. The receiver thread starts before the spawn: the
    // child waits for the first `GETATTR` of each root.
    let (files, files_child) = if areas.is_empty() {
        (None, None)
    } else {
        let policy = fuse_policy.map(|grants| crate::linux_graft::FilePolicy {
            grants,
            decider: config.file_decider.clone(),
            events: recorder
                .as_ref()
                .map(crate::linux_watch::RecorderSetup::sender),
        });
        let (setup, child) = crate::linux_graft::FileAreasSetup::new(&areas, policy)?;
        (Some(setup), Some(child))
    };

    let plan = ChildPlan {
        // The PID fits in pid_t: the kernel limit is 2^22.
        #[allow(clippy::cast_possible_wrap)]
        parent_pid: pid as libc::pid_t,
        unshare_flags,
        uid_map: format!("{uid} {uid} 1\n").into_bytes(),
        gid_map: format!("{gid} {gid} 1\n").into_bytes(),
        proxy_sockets: proxy_sockets.as_ref().map(|p| p.child),
        mounts,
        cwd: if has_mntns {
            to_cstring(&config.cwd)
        } else {
            None
        },
        bring_up_lo: config.network == NetworkMode::LocalhostOnly || is_proxy,
        no_new_privs: ruleset.is_some() || recorder.is_some(),
        ruleset,
        recorder: recorder.as_ref().map(|r| r.child.clone()),
        files: files_child,
        orphans: if enforce { Orphans::End } else { Orphans::Keep },
    };

    let effective_env = if is_proxy {
        proxy_env(env, super::linux_proxynet::child_proxy_addr())
    } else {
        env.clone()
    };

    let mut command = Command::new(cmd);
    command.args(args);
    command.current_dir(&config.cwd);
    command.env_clear();
    command.envs(&effective_env);
    command.stdin(Stdio::inherit());
    command.stdout(Stdio::inherit());
    command.stderr(Stdio::inherit());
    // SAFETY: `ChildPlan::run` uses only async-signal-safe raw system calls
    // on data prepared before fork.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        command.pre_exec(move || plan.run());
    }

    let spawn_result = command.spawn();
    // Drop the closure (and with it the ruleset fd).
    drop(command);
    // Drop the parent copy of the socket end of the child. The supervisor
    // then sees EOF if the child died before it sent the listener.
    let events = recorder.map(crate::linux_watch::RecorderSetup::into_events);
    // Without a decider the supervisor makes no event. The caller gets no
    // channel, so it starts no reader. The supervisor then sends into a
    // closed channel and ignores the error. A decider makes an event for
    // each question, so `pent denials` shows the refusals of the questions.
    let events = if config.decider.is_some() || config.file_decider.is_some() {
        events
    } else {
        None
    };

    let mut child = spawn_result.map_err(SandboxError::SpawnFailed)?;
    // `spawn` returns after the `exec` of the child, so the child has sent
    // its proxy listeners.
    let proxy_listeners = match proxy_sockets.map(|p| p.receive()).transpose() {
        Ok(listeners) => listeners,
        Err(e) => {
            // The child runs without its proxy; stop it. A failure means that
            // it has already exited.
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };

    let files = match files
        .map(crate::linux_graft::FileAreasSetup::finish)
        .transpose()
    {
        Ok(files) => files,
        Err(e) => {
            // The child runs without its areas; stop it. A failure means
            // that it has already exited.
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };

    Ok(Spawned {
        child,
        proxy_listeners,
        events,
        files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A rule below the home area lists each parent, the area root too, so
    /// that Landlock lets the program walk to it. In the area such a right
    /// covers no listing: not of `~/.ssh`, not of the home directory, and
    /// not below a parent deeper in the area or a `list` rule.
    #[test]
    fn a_listing_right_on_the_area_root_lists_nothing_in_the_area() {
        let home = Path::new("/home/u");
        let mut policy = AccessPolicy::for_fuse();
        policy.add_rule(Path::new("/home"), access::TRAVERSAL);
        policy.add_rule(home, access::TRAVERSAL);
        policy.add_rule(&home.join("proj/file"), access::READ_FILE);
        for dir in [
            ".local",
            ".local/share",
            ".local/share/foo",
            ".config",
            ".config/x",
        ] {
            policy.add_rule(&home.join(dir), access::TRAVERSAL);
        }
        for dir in [
            home.join(".ssh"),
            home.join(".password-store"),
            home.to_path_buf(),
            home.join(".local/share/keyrings"),
            home.join(".local/share/password-store"),
            home.join(".config/gh"),
        ] {
            assert_eq!(
                policy.rights_in_area(&dir, &[]) & access::READ_DIR,
                0,
                "{dir:?}"
            );
        }
        // The rule of the file itself stays.
        assert_ne!(
            policy.rights_in_area(&home.join("proj/file"), &[]) & access::READ_FILE,
            0
        );
    }
    use crate::SandboxPaths;
    use serial_test::serial;
    use tempfile::TempDir;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct TestDirs {
        workspace: PathBuf,
        _temp: TempDir,
    }

    fn make_test_dirs() -> TestDirs {
        #[allow(clippy::unwrap_used)] // infra-only helper, no meaningful error recovery
        let temp = tempfile::tempdir().unwrap();
        let workspace = temp.path().join("workspace");
        std::fs::create_dir_all(&workspace).ok();
        TestDirs {
            workspace,
            _temp: temp,
        }
    }

    // ========================================================================
    // Constants tests
    // ========================================================================

    #[test]
    fn the_areas_are_the_directories_outside_the_base() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let root = std::fs::canonicalize(tmp.path())?;
        for dir in [
            "usr/bin",
            "usr/share",
            "usr/local",
            "etc/x",
            "home/u",
            "opt",
            "tmp/h",
            "srv",
        ] {
            std::fs::create_dir_all(root.join(dir))?;
        }
        std::fs::write(root.join("file"), "")?;
        std::os::unix::fs::symlink("opt", root.join("link"))?;
        let base: Vec<PathBuf> = ["usr/bin", "usr/share", "etc", "tmp"]
            .iter()
            .map(|p| root.join(p))
            .collect();
        let private = vec![root.join("tmp")];
        let areas = |home: &str| fuse_areas_in(&root, &base, &private, Some(&root.join(home)));
        // A directory beside the base is an area; a directory that holds a
        // path of the base is walked; a file, a link and the base are not.
        let expected: Vec<PathBuf> = ["home", "opt", "srv", "tmp/h", "usr/local"]
            .iter()
            .map(|p| root.join(p))
            .collect();
        assert_eq!(areas("tmp/h"), expected);
        // A home directory in an area adds nothing, and one in the base is
        // no area.
        let without_home: Vec<PathBuf> = ["home", "opt", "srv", "usr/local"]
            .iter()
            .map(|p| root.join(p))
            .collect();
        assert_eq!(areas("home/u"), without_home);
        assert_eq!(areas("etc/x"), without_home);
        Ok(())
    }

    #[test]
    fn test_min_landlock_abi() {
        assert_eq!(MIN_LANDLOCK_ABI, 3);
    }

    // ========================================================================
    // The private `/proc` of the child (finding LS-3)
    // ========================================================================

    /// The mount table of a plain host: one `proc` mount and nothing in it.
    const HOST_MOUNTINFO: &str = "\
23 28 0:22 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw
24 28 0:23 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw
25 28 0:5 / /dev rw,nosuid shared:2 - devtmpfs devtmpfs rw,size=1622056k
28 1 0:21 / / rw,relatime shared:1 - tmpfs none rw
";

    /// The mount table inside a container. The runtime hides `/proc/acpi`
    /// with a tmpfs and `/proc/kcore` with a bind mount of `/dev/null`.
    /// This layout makes the kernel refuse a new `proc` mount.
    const CONTAINER_MOUNTINFO: &str = "\
875 307 0:35 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
888 875 0:107 / /proc/acpi rw,relatime - tmpfs tmpfs rw,size=16k
889 875 0:7 /null /proc/kcore rw,nosuid - devtmpfs devtmpfs rw,size=1622056k
890 875 0:7 /null /proc/keys rw,nosuid - devtmpfs devtmpfs rw,size=1622056k
307 1 0:36 / / rw,relatime - overlay overlay rw
";

    #[test]
    fn a_plain_host_hides_no_part_of_proc() {
        assert!(hidden_proc_paths(HOST_MOUNTINFO).is_empty());
    }

    #[test]
    fn a_container_hides_the_masked_paths_of_proc() {
        assert_eq!(
            hidden_proc_paths(CONTAINER_MOUNTINFO),
            vec![
                "/proc/acpi".to_string(),
                "/proc/kcore".to_string(),
                "/proc/keys".to_string(),
            ]
        );
    }

    #[test]
    fn a_mount_below_another_filesystem_is_not_a_hidden_part_of_proc() {
        // The parent of the tmpfs is the root mount, not the `proc` mount,
        // so the path is not inside `/proc`.
        let layout = "\
23 28 0:22 / /proc rw,relatime - proc proc rw
30 28 0:40 / /var/tmp rw,relatime - tmpfs tmpfs rw
28 1 0:21 / / rw,relatime - tmpfs none rw
";
        assert!(hidden_proc_paths(layout).is_empty());
    }

    #[test]
    fn a_line_without_the_separator_does_not_stop_the_reader() {
        let layout = format!("this line has no separator\n{CONTAINER_MOUNTINFO}");
        assert_eq!(hidden_proc_paths(&layout).len(), 3);
    }

    #[test]
    fn the_mount_step_follows_the_answer_of_the_probe() {
        let shared = ProcIsolation::Shared(ProcDenial(libc::EPERM));
        // The sandbox asks for the namespace. It gets it
        // only where the kernel gives the private `proc` mount with it.
        assert_eq!(
            pid_namespace_flag(PidNamespace::Wanted, ProcIsolation::Private),
            libc::CLONE_NEWPID
        );
        assert_eq!(pid_namespace_flag(PidNamespace::Wanted, shared), 0);
        // A run without enforcement never gets the namespace.
        assert_eq!(
            pid_namespace_flag(PidNamespace::NotWanted, ProcIsolation::Private),
            0
        );
        assert_eq!(pid_namespace_flag(PidNamespace::NotWanted, shared), 0);
    }

    #[test]
    fn a_private_proc_makes_no_warning() {
        assert!(ProcIsolation::Private.warning_lines().is_empty());
    }

    #[test]
    fn a_shared_proc_names_what_the_command_can_see() {
        // The layout comes from the data of the test, not from the host, so
        // the lines are the same on each machine.
        let hidden = hidden_proc_paths(CONTAINER_MOUNTINFO);
        let lines = ProcIsolation::Shared(ProcDenial(libc::EPERM)).warning_lines_from(&hidden);
        let text = lines.join("\n");
        assert!(
            text.contains("private /proc"),
            "the warning must name the protection:\n{text}"
        );
        assert!(
            text.contains("EPERM"),
            "the warning must name the error of the kernel:\n{text}"
        );
        // The words of a denied access must not appear: a reader of the
        // output, and a test, looks for them.
        assert!(
            !text.contains("Operation not permitted"),
            "the warning must not read like a denied access:\n{text}"
        );
        assert!(
            text.contains("/proc/acpi"),
            "the warning must name the mount that hides a part of /proc:\n{text}"
        );
        assert!(
            text.contains("PID namespace of this host"),
            "the warning must say which processes the command sees:\n{text}"
        );
        assert!(
            text.contains("/proc/<pid>/cmdline"),
            "the warning must name the file that leaks:\n{text}"
        );
        // SEC-8: the program can signal pentd, the monitor and the shell.
        assert!(
            text.contains("send a signal to each process of this user") && text.contains("pentd"),
            "the warning must name the signals to the processes of the user:\n{text}"
        );
        // Each line is short enough for one warning of the terminal.
        for line in &lines {
            assert!(line.len() <= 100, "the line is too long: {line}");
        }
    }

    #[test]
    fn the_short_list_names_three_paths_and_counts_the_rest() {
        let four = vec![
            "/proc/a".to_string(),
            "/proc/b".to_string(),
            "/proc/c".to_string(),
            "/proc/d".to_string(),
        ];
        assert_eq!(short_list(&four), "/proc/a, /proc/b, /proc/c and more");
        assert_eq!(short_list(&four[..2]), "/proc/a, /proc/b");
        assert_eq!(short_list(&[]), "");
    }

    /// The children of the thread that runs this test.
    ///
    /// `/proc/self/task/<tid>/children` names only the children of one
    /// thread, so another test that spawns a process does not appear here.
    fn children_of_this_thread() -> Option<String> {
        // SAFETY: gettid(2) has no preconditions.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let tid = unsafe { libc::gettid() };
        std::fs::read_to_string(format!("/proc/self/task/{tid}/children")).ok()
    }

    #[test]
    #[serial]
    fn the_probe_answers_and_leaves_no_process_behind() {
        let Some(before) = children_of_this_thread() else {
            eprintln!(
                "SKIP the_probe_answers_and_leaves_no_process_behind: \
                 this kernel has no /proc/<pid>/task/<tid>/children"
            );
            return;
        };
        assert!(
            before.trim().is_empty(),
            "the test starts with a child of its own thread: {before}"
        );
        let answer = probe_proc_isolation();
        // The host of this test either gives the private `proc` mount or
        // names the reason. Both answers are correct; the probe must not
        // hang and must not leave a process.
        match answer {
            ProcIsolation::Private => {}
            ProcIsolation::Shared(denial) => {
                assert_ne!(
                    denial.error().raw_os_error(),
                    Some(0),
                    "a refusal must carry an error number"
                );
            }
        }
        let after = children_of_this_thread().unwrap_or_default();
        assert!(
            after.trim().is_empty(),
            "the probe left a process behind: {after}"
        );
    }

    #[test]
    #[serial]
    fn the_probe_costs_one_fork_for_the_life_of_the_process() {
        use std::sync::atomic::Ordering;
        // The answer comes from the cache after the first call, whichever
        // test asked first.
        let first = proc_isolation();
        let runs = PROBE_RUNS.load(Ordering::SeqCst);
        assert!(runs >= 1, "the first call must run the probe");
        for _ in 0..5 {
            assert_eq!(proc_isolation(), first, "the answer must not change");
        }
        assert_eq!(
            PROBE_RUNS.load(Ordering::SeqCst),
            runs,
            "a later call must not fork again"
        );
    }

    // ========================================================================
    // check_available tests
    // ========================================================================

    #[test]
    fn test_check_available_matches_the_abi_of_the_kernel() {
        // The function says that Landlock is available exactly when the
        // kernel reports an ABI version. An earlier version of this test
        // asserted nothing.
        let abi = crate::linux_landlock::abi_version();
        assert_eq!(
            check_available().is_ok(),
            abi.is_ok(),
            "check_available and abi_version disagree: {abi:?}"
        );
        if let Ok(abi) = abi {
            assert!(
                abi >= crate::linux_landlock::MIN_ABI,
                "pent requires ABI {} or later, and the kernel reports {abi}",
                crate::linux_landlock::MIN_ABI
            );
        }
    }

    // ========================================================================
    // build_landlock_ruleset tests
    // ========================================================================

    fn make_test_config() -> SandboxConfig {
        SandboxConfig::new(
            PathBuf::from("/tmp/test-workspace"),
            SandboxPaths::default(),
            PathBuf::from("/tmp/test-workspace"),
        )
    }

    #[test]
    fn test_build_landlock_ruleset_basic() {
        let config = make_test_config();
        let result = build_landlock_ruleset(&config, &[]);
        // May fail if Landlock not available, that's ok
        if check_available().is_ok() {
            assert!(
                result.is_ok(),
                "Should build ruleset on Landlock-enabled system"
            );
        }
    }

    #[test]
    fn test_build_landlock_ruleset_with_path_dirs() {
        let config = make_test_config();
        let path_dirs = vec![PathBuf::from("/usr/bin"), PathBuf::from("/bin")];
        let result = build_landlock_ruleset(&config, &path_dirs);
        if check_available().is_ok() {
            assert!(result.is_ok());
        }
    }

    #[test]
    fn test_build_landlock_ruleset_with_mounts() {
        use crate::Mount;
        let config = make_test_config()
            .with_mount(Mount {
                path: PathBuf::from("/opt/tools"),
                readonly: true,
            })
            .with_mount(Mount {
                path: PathBuf::from("/var/data"),
                readonly: false,
            });
        let result = build_landlock_ruleset(&config, &[]);
        if check_available().is_ok() {
            assert!(result.is_ok());
        }
    }

    #[test]
    fn test_build_landlock_ruleset_skips_nonexistent_paths() {
        let config = SandboxConfig::new(
            PathBuf::from("/nonexistent/workspace/12345"),
            SandboxPaths::default(),
            PathBuf::from("/tmp"),
        );
        let result = build_landlock_ruleset(&config, &[]);
        // Should not fail due to nonexistent paths - they're skipped
        if check_available().is_ok() {
            assert!(result.is_ok());
        }
    }

    // ========================================================================
    // spawn_with_landlock tests
    // ========================================================================

    #[test]
    #[serial]
    fn test_spawn_with_landlock_true_command() -> TestResult {
        use std::collections::HashMap;

        let dirs = make_test_dirs();
        let config = SandboxConfig::new(
            dirs.workspace.clone(),
            SandboxPaths::default(),
            dirs.workspace.clone(),
        );
        let Some(true_bin) = which("true") else {
            return Ok(()); // skip: no `true` in PATH
        };
        let path_dirs = test_path_dirs(&true_bin);
        let env = HashMap::new();

        let result =
            spawn_with_landlock(&config, &true_bin.to_string_lossy(), &[], &env, &path_dirs);

        if check_available().is_ok() {
            match result {
                Ok((mut child, _proxy)) => {
                    let status = child
                        .wait()
                        .map_err(|e| format!("Failed to wait on child: {e}"))?;
                    assert!(status.success(), "true command should succeed");
                }
                Err(SandboxError::SpawnFailed(err))
                    if err.kind() == std::io::ErrorKind::PermissionDenied =>
                {
                    // Some CI/container environments expose Landlock but deny
                    // applying it in pre_exec.
                }
                Err(e) => return Err(format!("spawn_with_landlock failed: {e:?}").into()),
            }
        }
        Ok(())
    }

    #[test]
    #[serial]
    fn test_spawn_with_landlock_echo_command() -> TestResult {
        use std::collections::HashMap;

        let dirs = make_test_dirs();
        let config = SandboxConfig::new(
            dirs.workspace.clone(),
            SandboxPaths::default(),
            dirs.workspace.clone(),
        );
        let Some(echo_bin) = which("echo") else {
            return Ok(()); // skip: no `echo` in PATH
        };
        let path_dirs = test_path_dirs(&echo_bin);
        let env = HashMap::new();

        let result = spawn_with_landlock(
            &config,
            &echo_bin.to_string_lossy(),
            &["hello".to_string()],
            &env,
            &path_dirs,
        );

        if check_available().is_ok() {
            match result {
                Ok((mut child, _proxy)) => {
                    let status = child
                        .wait()
                        .map_err(|e| format!("Failed to wait on child: {e}"))?;
                    assert!(status.success());
                }
                Err(SandboxError::SpawnFailed(err))
                    if err.kind() == std::io::ErrorKind::PermissionDenied =>
                {
                    // Some CI/container environments expose Landlock but deny
                    // applying it in pre_exec.
                }
                Err(e) => return Err(format!("spawn_with_landlock failed: {e:?}").into()),
            }
        }
        Ok(())
    }

    #[test]
    #[serial]
    fn test_spawn_with_landlock_nonexistent_command() {
        use std::collections::HashMap;

        let dirs = make_test_dirs();
        let config = SandboxConfig::new(
            dirs.workspace.clone(),
            SandboxPaths::default(),
            dirs.workspace.clone(),
        );
        let env = HashMap::new();

        let result = spawn_with_landlock(&config, "/nonexistent/command/12345", &[], &env, &[]);

        if check_available().is_ok() {
            // Should fail to spawn nonexistent command
            assert!(result.is_err());
        }
    }
    /// Execute-only access must NOT include `ReadFile`.
    ///
    /// Paths in `paths.execute` should be execute-only: the sandboxed process
    /// can `execve` binaries there but cannot `open(O_RDONLY)` them (which
    /// would let an attacker exfiltrate binary content).
    ///
    /// System library paths (`READ_EXECUTE`) intentionally DO include
    /// `ReadFile` because the dynamic linker uses `open()` to load `.so` files.
    #[test]
    fn test_execute_access_excludes_read_file() {
        assert_eq!(access::EXECUTE_ONLY & access::READ_FILE, 0);
        assert_ne!(access::READ_EXECUTE & access::READ_FILE, 0);
        assert_eq!(access::ALL & access::EXECUTE_ONLY, access::EXECUTE_ONLY);
    }

    // ========================================================================
    // Device set, masks and ordering
    // ========================================================================

    #[test]
    fn test_dev_paths_are_minimal() {
        assert!(!DEV_RW_PATHS.contains(&"/dev"));
        assert!(!DEV_READ_PATHS.contains(&"/dev"));
        for p in ["/dev/shm", "/dev/mqueue"] {
            assert!(!DEV_RW_PATHS.contains(&p), "{p} must not be a device path");
            assert!(!DEV_READ_PATHS.contains(&p));
        }
        // `/dev/shm` is writable only as a private tmpfs.
        assert!(TEMP_PATHS.contains(&"/dev/shm"));
        assert!(PRIVATE_DIRS.iter().any(|d| d.path == "/dev/shm"));
        assert!(!TEMP_PATHS.contains(&"/dev/mqueue"));
        for p in ["/dev/null", "/dev/tty", "/dev/pts", "/dev/ptmx"] {
            assert!(DEV_RW_PATHS.contains(&p), "{p} must be writable");
        }
        assert!(DEV_READ_PATHS.contains(&"/dev/urandom"));
    }

    #[test]
    fn a_machine_id_has_the_form_of_systemd() {
        let text = machine_id_text([0xff; 16]);
        let (hex, newline) = text.split_at(32);
        assert_eq!(newline, b"\n");
        assert!(hex
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)));
        // The version nibble is 4 and the variant bits are `10`.
        assert_eq!(hex.get(12), Some(&b'4'));
        assert_eq!(hex.get(16), Some(&b'b'));
        assert_eq!(
            machine_id_text([0; 16]).get(..32),
            Some(b"00000000000040008000000000000000".as_slice())
        );
        assert_eq!(
            machine_id_text([0x12, 0x34, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xab]).get(..32),
            Some(b"123400000000400080000000000000ab".as_slice())
        );
    }

    #[test]
    fn two_plans_give_two_machine_ids() {
        let plan = plan_private_dirs(&make_test_config(), &[], &[], 4242);
        let (Some(Ok(a)), Some(Ok(b))) = (plan_machine_id(&plan), plan_machine_id(&plan)) else {
            eprintln!("skip: this host has no machine-id or no private tmpfs");
            return;
        };
        assert_ne!(a.content, b.content);
        assert_eq!(a.targets, b.targets);
        // The stage is inside a private tmpfs, never on the host.
        let stage = PathBuf::from(a.stage.to_string_lossy().into_owned());
        assert!(
            plan.hides(&stage),
            "the stage {} is on the host",
            stage.display()
        );
    }

    /// The mask covers the copy of D-Bus too, one time when it is a link
    /// to the file of systemd.
    #[test]
    fn the_machine_id_mask_covers_each_copy_one_time() -> TestResult {
        let temp = tempfile::tempdir()?;
        let root = std::fs::canonicalize(temp.path())?;
        let systemd = root.join("machine-id");
        let dbus = root.join("dbus-machine-id");
        let link = root.join("dbus-link");
        std::fs::write(&systemd, "x\n")?;
        std::fs::write(&dbus, "y\n")?;
        std::os::unix::fs::symlink(&systemd, &link)?;
        let missing = root.join("missing");
        let plan = PrivatePlan::default();
        let paths = [
            systemd.as_path(),
            dbus.as_path(),
            link.as_path(),
            missing.as_path(),
        ];
        assert_eq!(machine_id_targets(&paths, &plan), vec![systemd, dbus]);
        Ok(())
    }

    #[test]
    fn the_unified_cgroup_comes_from_the_line_of_cgroup_v2() {
        let text = "12:cpu,cpuacct:/old\n0::/user.slice/app.scope\n";
        assert_eq!(
            unified_cgroup(text),
            Some(PathBuf::from("user.slice/app.scope"))
        );
        assert_eq!(unified_cgroup("0::/\n"), Some(PathBuf::new()));
        assert_eq!(unified_cgroup("12:cpu:/old\n"), None);
        assert_eq!(unified_cgroup("0::relative\n"), None);
        assert_eq!(unified_cgroup("0::/a/../../etc\n"), None);
        assert_eq!(unified_cgroup("0::/a/./b\n"), Some(PathBuf::from("a/b")));
    }

    #[test]
    fn the_limit_files_come_from_the_cgroup_and_its_parents() -> TestResult {
        let root = tempfile::tempdir()?;
        let leaf = root.path().join("a/b");
        std::fs::create_dir_all(&leaf)?;
        for (dir, name) in [
            (root.path().to_path_buf(), "cgroup.controllers"),
            (root.path().join("a"), "memory.max"),
            (leaf.clone(), "cpu.max"),
            (leaf.clone(), "cgroup.procs"),
            (leaf.clone(), "memory.stat"),
        ] {
            std::fs::write(dir.join(name), "max\n")?;
        }
        let mut files = cgroup_limit_files_in(root.path(), Path::new("a/b"));
        files.sort();
        let mut want = vec![
            root.path().join("cgroup.controllers"),
            root.path().join("a/memory.max"),
            leaf.join("cpu.max"),
        ];
        want.sort();
        assert_eq!(files, want);
        Ok(())
    }

    #[test]
    fn the_base_holds_a_path_dir_only_inside_a_system_path() -> TestResult {
        let Some(system) = SYSTEM_PATHS.iter().map(Path::new).find(|p| p.is_dir()) else {
            eprintln!("skip: this host has no system path");
            return Ok(());
        };
        let temp = tempfile::tempdir()?;
        let own = temp.path().join("bin");
        std::fs::create_dir(&own)?;
        let link = temp.path().join("profile-bin");
        std::os::unix::fs::symlink(system, &link)?;
        let path_env = format!("{}:{}", own.display(), link.display());
        let dirs = base_path_dirs(&path_env);
        assert!(
            !dirs.contains(&own),
            "{own:?} is not a system path: {dirs:?}"
        );
        assert!(
            dirs.contains(&link),
            "the link reaches {system:?}: {dirs:?}"
        );
        assert!(dirs.contains(&std::fs::canonicalize(system)?));
        Ok(())
    }

    #[test]
    fn test_system_paths_include_nix_store() {
        assert!(SYSTEM_PATHS.contains(&"/nix/store"));
        assert!(!SYSTEM_PATHS.contains(&"/"));
    }

    // ========================================================================
    // Private temporary and runtime directories
    // ========================================================================

    /// A configuration with the workspace under `/tmp`.
    fn private_test_config(workspace: &Path) -> SandboxConfig {
        SandboxConfig::new(
            workspace.to_path_buf(),
            SandboxPaths::default(),
            workspace.to_path_buf(),
        )
    }

    #[test]
    fn test_private_dirs_cover_tmp_and_run() {
        let plan = plan_private_dirs(&make_test_config(), &[], &[], 4242);
        assert!(
            plan.covered.contains(&PathBuf::from("/tmp")),
            "/tmp must get a private tmpfs"
        );
        assert!(
            plan.covered.contains(&PathBuf::from("/run")),
            "/run must get a private tmpfs"
        );
        if Path::new("/dev/shm").is_dir() {
            assert!(
                plan.covered.contains(&PathBuf::from("/dev/shm")),
                "/dev/shm must get a private tmpfs"
            );
        }
        // `/var/run` points to `/run` on this host, so it needs no own mount.
        assert_eq!(plan.covered.len(), plan.mounts.len());
    }

    #[test]
    fn test_private_dirs_bind_a_workspace_under_tmp() -> TestResult {
        let temp = tempfile::Builder::new()
            .prefix("pent-private-")
            .tempdir_in("/tmp")?;
        let workspace = temp.path().join("ws");
        std::fs::create_dir_all(&workspace)?;
        let plan = plan_private_dirs(&private_test_config(&workspace), &[], &[], 4242);
        assert!(
            plan.visible.contains(&workspace),
            "the workspace under /tmp must stay visible: {:?}",
            plan.visible
        );
        assert!(!plan.hides(&workspace));
        assert!(plan.hides(Path::new("/tmp/some-host-file")));
        Ok(())
    }

    #[test]
    fn test_private_dirs_keep_the_system_paths() {
        let plan = plan_private_dirs(&make_test_config(), &[], &[], 4242);
        for keep in ["/run/current-system", "/run/wrappers/bin"] {
            if !Path::new(keep).exists() {
                continue; // not a NixOS host
            }
            assert!(
                plan.visible.contains(&PathBuf::from(keep)),
                "{keep} must stay visible"
            );
        }
        assert!(plan.hides(Path::new("/run/dbus/system_bus_socket")));
        assert!(plan.hides(Path::new("/run/tailscale/tailscaled.sock")));
    }

    #[test]
    fn test_private_dirs_make_an_empty_runtime_directory() {
        let plan = plan_private_dirs(&make_test_config(), &[], &[], 4242);
        let runtime = CString::new("/run/user/4242").unwrap_or_default();
        let bind = plan.binds.iter().find(|b| b.target == runtime);
        assert_eq!(
            bind.map(|b| b.kind),
            Some(BindKind::EmptyDirectory(0o700)),
            "the plan must make an empty /run/user/4242"
        );
        assert!(
            plan.hides(Path::new("/run/user/4242/bus")),
            "the runtime directory stays empty"
        );
    }

    /// NET-3. A rule for one path below a private directory gives the child
    /// that path only. The parent of the path stays an empty directory of
    /// the tmpfs, so the sibling sockets of the host do not come back.
    #[test]
    fn test_private_dirs_bind_the_named_path_not_its_parent() -> TestResult {
        let temp = tempfile::Builder::new()
            .prefix("pent-net3-")
            .tempdir_in("/tmp")?;
        let base = std::fs::canonicalize(temp.path())?;
        let allowed = base.join("allowed");
        std::fs::create_dir_all(&allowed)?;
        let mut config = make_test_config();
        config.paths.read_write = vec![allowed.to_string_lossy().into_owned()];
        // The CLI adds each parent of a rule to the traversal list.
        config.paths.traversal = base
            .ancestors()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let plan = plan_private_dirs(&config, &[], &[], 4242);
        assert!(
            plan.visible.contains(&allowed),
            "the named directory must stay visible: {:?}",
            plan.visible
        );
        assert!(
            plan.hides(&base.join("victim.sock")),
            "a sibling of the named directory must stay hidden"
        );
        assert!(
            !plan.visible.contains(&base),
            "the parent of the named directory must not be bound: {:?}",
            plan.visible
        );
        Ok(())
    }

    /// NET-3. A rule for a file below a private directory binds that file,
    /// not the directory that holds it.
    #[test]
    fn test_private_dirs_bind_a_named_file() -> TestResult {
        let temp = tempfile::Builder::new()
            .prefix("pent-net3-file-")
            .tempdir_in("/tmp")?;
        let base = std::fs::canonicalize(temp.path())?;
        let file = base.join("config.toml");
        std::fs::write(&file, b"x")?;
        let mut config = make_test_config();
        config.paths.read = vec![file.to_string_lossy().into_owned()];
        config.paths.traversal = vec![base.to_string_lossy().into_owned()];
        let plan = plan_private_dirs(&config, &[], &[], 4242);
        let target = CString::new(file.to_string_lossy().as_bytes()).unwrap_or_default();
        let bind = plan.binds.iter().find(|b| b.target == target);
        assert_eq!(
            bind.map(|b| b.kind),
            Some(BindKind::File),
            "the plan must bind the file itself"
        );
        assert!(plan.hides(&base.join("secret")));
        Ok(())
    }

    #[test]
    fn test_mount_point_parents() {
        let parents = mount_point_parents(Path::new("/tmp/a/b/c"), Path::new("/tmp"));
        let want: Vec<CString> = ["/tmp/a", "/tmp/a/b"]
            .iter()
            .filter_map(|p| CString::new(*p).ok())
            .collect();
        assert_eq!(parents, want);
        assert!(mount_point_parents(Path::new("/tmp/a"), Path::new("/tmp")).is_empty());
    }

    #[test]
    fn test_fd_path() {
        let mut buf = [0u8; FD_PATH_LEN];
        assert_eq!(fd_path(0, &mut buf), Some(c"/proc/self/fd/0"));
        let mut buf = [0u8; FD_PATH_LEN];
        assert_eq!(fd_path(1234, &mut buf), Some(c"/proc/self/fd/1234"));
        let mut buf = [0u8; FD_PATH_LEN];
        assert_eq!(fd_path(-1, &mut buf), None);
    }

    /// The runtime directory of pentd is safe only below a directory that
    /// the sandbox covers, so the two lists must agree.
    #[test]
    fn test_hidden_roots_are_the_private_dirs() {
        let private: Vec<&str> = PRIVATE_DIRS.iter().map(|d| d.path).collect();
        let mut hidden = pent_settings::HIDDEN_ROOTS.to_vec();
        let mut sorted = private.clone();
        hidden.sort_unstable();
        sorted.sort_unstable();
        assert_eq!(hidden, sorted);
    }

    #[test]
    fn test_escape_sockets_hold_the_system_bus() {
        assert!(ESCAPE_SOCKETS.contains(&"/run/dbus/system_bus_socket"));
        assert!(ESCAPE_SOCKETS.contains(&"/var/run/dbus/system_bus_socket"));
        assert!(RESOLVER_SOCKETS.contains(&"/run/tailscale/tailscaled.sock"));
    }

    #[test]
    fn test_home_agent_sockets_find_a_gpg_socket() -> TestResult {
        use std::os::unix::net::UnixListener;
        let temp = tempfile::tempdir()?;
        let gnupg = temp.path().join(".gnupg");
        std::fs::create_dir_all(&gnupg)?;
        let socket = gnupg.join("S.gpg-agent.ssh");
        let listener = UnixListener::bind(&socket)?;
        let mut config = make_test_config();
        config.env.insert(
            "HOME".to_string(),
            temp.path().to_string_lossy().into_owned(),
        );
        let found = home_agent_sockets(&config);
        drop(listener);
        assert!(found.contains(&socket), "{found:?}");
        Ok(())
    }

    #[test]
    fn test_mask_targets_hide_a_home_agent_socket() -> TestResult {
        use std::os::unix::net::UnixListener;
        let temp = tempfile::tempdir()?;
        let ssh = temp.path().join(".ssh");
        std::fs::create_dir_all(&ssh)?;
        let socket = ssh.join("agent.4242");
        let listener = UnixListener::bind(&socket)?;
        let mut config = make_test_config();
        config.env.insert(
            "HOME".to_string(),
            temp.path().to_string_lossy().into_owned(),
        );
        let (_, files) = mask_targets(&config, 4242);
        let real = std::fs::canonicalize(&socket)?;
        drop(listener);
        assert!(files.contains(&real), "{files:?}");
        Ok(())
    }

    /// The layout of Ubuntu, of Fedora and of every host with
    /// `systemd-resolved`: `/etc/resolv.conf` is a relative symbolic link
    /// into `/run`. The test gives the link as data, so it runs on a host
    /// of any layout.
    #[test]
    fn test_resolv_target_follows_a_link_into_run() {
        let target = resolv_link_target(Path::new(RESOLV_CONF_PATH), |path| {
            if path == Path::new("/etc/resolv.conf") {
                Some(PathBuf::from("../run/systemd/resolve/stub-resolv.conf"))
            } else {
                None
            }
        });
        assert_eq!(
            target,
            Some(PathBuf::from("/run/systemd/resolve/stub-resolv.conf"))
        );
    }

    /// The plan of the child must hold the directory chain inside the tmpfs
    /// of `/run` and the bind at the target of the link. Without the chain
    /// the bind has no mount point, and the child reads no resolver.
    #[test]
    fn test_resolv_bind_makes_the_chain_inside_the_tmpfs() -> TestResult {
        let target = resolv_link_target(Path::new(RESOLV_CONF_PATH), |path| {
            if path == Path::new("/etc/resolv.conf") {
                Some(PathBuf::from("../run/systemd/resolve/stub-resolv.conf"))
            } else {
                None
            }
        })
        .ok_or("the link chain must have a target")?;
        let covered = vec![PathBuf::from("/tmp"), PathBuf::from("/run")];
        let source = Path::new("/run/user/1000/pent/resolv.conf");
        let bind = resolv_bind(source, &target, &covered).ok_or("the bind must exist")?;
        assert_eq!(
            bind.target.to_bytes(),
            b"/run/systemd/resolve/stub-resolv.conf"
        );
        let parents: Vec<&[u8]> = bind.parents.iter().map(|p| p.to_bytes()).collect();
        assert_eq!(parents, vec![&b"/run/systemd"[..], b"/run/systemd/resolve"]);
        assert_eq!(bind.kind, BindKind::File);
        assert_eq!(bind.access, BindAccess::ReadOnly);
        let mode = bind.forced_mode.ok_or("the bind must force the modes")?;
        assert_eq!((mode.dir, mode.file), (0o755, 0o644));
        Ok(())
    }

    /// A host where `/etc/resolv.conf` is a plain file (NixOS): the chain
    /// has no step, and the bind needs no directory above it.
    #[test]
    fn test_resolv_bind_of_a_plain_file_needs_no_chain() -> TestResult {
        let target = resolv_link_target(Path::new(RESOLV_CONF_PATH), |_| None)
            .ok_or("a plain file is its own target")?;
        assert_eq!(target, PathBuf::from("/etc/resolv.conf"));
        let covered = vec![PathBuf::from("/tmp"), PathBuf::from("/run")];
        let bind = resolv_bind(Path::new("/tmp/pent-1000/resolv.conf"), &target, &covered)
            .ok_or("the bind must exist")?;
        assert!(bind.parents.is_empty(), "{:?}", bind.parents);
        assert_eq!(bind.target.to_bytes(), b"/etc/resolv.conf");
        Ok(())
    }

    /// A chain of two links ends at the last path, and the chain stops at
    /// [`RESOLV_LINK_LIMIT`] steps, so a loop gives no target.
    #[test]
    fn test_resolv_target_follows_two_links_and_keeps_a_limit() {
        let two = |path: &Path| match path.to_str() {
            Some("/etc/resolv.conf") => Some(PathBuf::from("/run/resolvconf/resolv.conf")),
            Some("/run/resolvconf/resolv.conf") => {
                Some(PathBuf::from("../systemd/resolve/resolv.conf"))
            }
            _ => None,
        };
        assert_eq!(
            resolv_link_target(Path::new(RESOLV_CONF_PATH), two),
            Some(PathBuf::from("/run/systemd/resolve/resolv.conf"))
        );
        // A loop of two links. The limit ends the walk.
        let loop_links = |path: &Path| match path.to_str() {
            Some("/etc/resolv.conf") => Some(PathBuf::from("/run/a")),
            Some("/run/a") => Some(PathBuf::from("/run/b")),
            Some("/run/b") => Some(PathBuf::from("/run/a")),
            _ => None,
        };
        assert_eq!(
            resolv_link_target(Path::new(RESOLV_CONF_PATH), loop_links),
            None
        );
        // A chain of exactly the limit of links still has no end.
        let long = |path: &Path| {
            let name = path.to_str()?;
            let step: usize = name.strip_prefix("/run/step")?.parse().ok()?;
            Some(PathBuf::from(format!(
                "/run/step{}",
                step.saturating_add(1)
            )))
        };
        assert_eq!(resolv_link_target(Path::new("/run/step0"), long), None);
    }

    /// A link inside a private directory that points out of every private
    /// directory gives no target: pent does not control that path, so the
    /// child keeps no resolver and each name lookup fails.
    #[test]
    fn test_resolv_target_refuses_a_link_out_of_a_private_dir() {
        let out = |path: &Path| match path.to_str() {
            Some("/etc/resolv.conf") => Some(PathBuf::from("/run/resolvconf/resolv.conf")),
            Some("/run/resolvconf/resolv.conf") => Some(PathBuf::from("/etc/resolv.conf.host")),
            _ => None,
        };
        assert_eq!(resolv_link_target(Path::new(RESOLV_CONF_PATH), out), None);
    }

    #[test]
    fn test_is_explicitly_allowed() {
        let mask = Path::new("/run/user/1000");
        let ancestor_only = vec![PathBuf::from("/"), PathBuf::from("/run")];
        assert!(!is_explicitly_allowed(mask, &ancestor_only));
        let inside = vec![PathBuf::from("/run/user/1000/bus")];
        assert!(is_explicitly_allowed(mask, &inside));
        let exact = vec![PathBuf::from("/run/user/1000")];
        assert!(is_explicitly_allowed(mask, &exact));
        let sibling = vec![PathBuf::from("/run/user/10000")];
        assert!(!is_explicitly_allowed(mask, &sibling));
    }

    #[test]
    fn test_mask_targets_skip_configured_runtime_dir() {
        let mut paths = SandboxPaths::default();
        paths.read_write.push("/run/user/4242/app".to_string());
        let config = SandboxConfig::new(PathBuf::from("/tmp"), paths, PathBuf::from("/tmp"));
        let (dirs, _) = mask_targets(&config, 4242);
        assert!(!dirs.contains(&PathBuf::from("/run/user/4242")));
    }

    /// The child hides the host resolver sockets unless the network is
    /// unrestricted. The test checks only the sockets that exist here.
    #[test]
    fn test_mask_targets_hide_resolver_sockets() {
        let present: Vec<PathBuf> = RESOLVER_SOCKETS
            .iter()
            .filter_map(|s| std::fs::canonicalize(s).ok())
            .collect();
        let base = || {
            SandboxConfig::new(
                PathBuf::from("/tmp"),
                SandboxPaths::default(),
                PathBuf::from("/tmp"),
            )
        };
        let (_, restricted) = mask_targets(
            &base().with_network(NetworkMode::ProxyOnly {
                proxy_addr: crate::linux_proxynet::child_proxy_addr(),
                dns_port: crate::linux_proxynet::CHILD_DNS_PORT,
            }),
            4242,
        );
        let (_, open) = mask_targets(&base().with_network(NetworkMode::Unrestricted), 4242);
        for socket in &present {
            assert!(restricted.contains(socket), "{}", socket.display());
            assert!(!open.contains(socket), "{}", socket.display());
        }
    }

    #[test]
    fn test_write_helper_writes_all() -> TestResult {
        use std::io::Read as _;
        use std::os::fd::AsRawFd as _;
        let (mut r, w) = std::os::unix::net::UnixStream::pair()?;
        write_all_fd(w.as_raw_fd(), b"abcd")?;
        drop(w);
        let mut buf = Vec::new();
        r.read_to_end(&mut buf)?;
        assert_eq!(buf, b"abcd");
        Ok(())
    }

    /// With `LocalhostOnly`, the child must write its UID map
    /// before Landlock applies. A wrong order runs the child as UID 65534.
    #[test]
    #[serial]
    fn test_spawn_keeps_real_uid() -> TestResult {
        use std::collections::HashMap;
        if check_available().is_err() {
            return Ok(());
        }
        let (Some(sh), Some(id_bin)) = (which("sh"), which("id")) else {
            return Ok(()); // skip: no sh or id in PATH
        };
        let dirs = make_test_dirs();
        let config = SandboxConfig::new(
            dirs.workspace.clone(),
            SandboxPaths::default(),
            dirs.workspace.clone(),
        )
        .with_network(NetworkMode::LocalhostOnly);
        let mut path_dirs = test_path_dirs(&sh);
        path_dirs.extend(test_path_dirs(&id_bin));
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        let script = format!("[ \"$({} -u)\" = {uid} ]", id_bin.display());
        let (mut child, _proxy) = spawn_with_landlock(
            &config,
            &sh.to_string_lossy(),
            &["-c".to_string(), script],
            &HashMap::new(),
            &path_dirs,
        )
        .map_err(|e| format!("spawn failed: {e:?}"))?;
        assert!(
            child.wait()?.success(),
            "the child must run with the real UID, not 65534"
        );
        Ok(())
    }

    /// A number without a space after it is a part of a PID, and 0 is
    /// never a PID: `kill(0)` would reach the whole process group.
    #[test]
    fn the_children_list_gives_only_whole_pids_above_zero() {
        let pids = |list: &[u8]| child_pids(list).collect::<Vec<_>>();
        assert_eq!(pids(b"12 345 "), [12, 345]);
        assert_eq!(pids(b"12 345"), [12]);
        assert_eq!(pids(b"123"), Vec::<libc::pid_t>::new());
        assert_eq!(pids(b""), Vec::<libc::pid_t>::new());
        assert_eq!(pids(b"0 7 "), [7]);
        assert_eq!(pids(b"-1 x1 8 "), [8]);
        assert_eq!(pids(b"99999999999 9 "), [9]);
        assert_eq!(pids(b"  4  "), [4]);
    }

    /// A model of the children of the stub for [`end_tree`]. A process
    /// dies one reap after its kill, unless it is `stuck` (an
    /// uninterruptible sleep). When it dies, its own children come up to
    /// the stub.
    #[derive(Default)]
    struct ModelTree {
        children: Vec<libc::pid_t>,
        killed: Vec<libc::pid_t>,
        reaped: Vec<libc::pid_t>,
        stuck: Vec<libc::pid_t>,
        /// The children of each process: they come up when it dies.
        below: Vec<(libc::pid_t, Vec<libc::pid_t>)>,
        /// The number of `expired` calls that answer false.
        time_left: usize,
        pauses: usize,
        read_error: bool,
    }

    impl OrphanTree for ModelTree {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.read_error {
                return Err(std::io::Error::from_raw_os_error(libc::EIO));
            }
            let text: String = self.children.iter().map(|p| format!("{p} ")).collect();
            let bytes = text.as_bytes();
            let n = bytes.len().min(buf.len());
            buf[..n].copy_from_slice(&bytes[..n]);
            Ok(n)
        }

        fn kill(&mut self, pid: libc::pid_t) {
            assert!(
                self.children.contains(&pid),
                "a kill of {pid}, which is no child"
            );
            self.killed.push(pid);
        }

        fn reap(&mut self, pid: libc::pid_t) -> bool {
            assert!(
                self.children.contains(&pid),
                "a reap of {pid}, which is no child"
            );
            if !self.killed.contains(&pid) || self.stuck.contains(&pid) {
                return false;
            }
            self.children.retain(|p| *p != pid);
            self.reaped.push(pid);
            if let Some((_, below)) = self.below.iter().find(|(p, _)| *p == pid) {
                self.children.extend(below.iter().copied());
            }
            true
        }

        fn expired(&mut self) -> bool {
            match self.time_left.checked_sub(1) {
                Some(left) => {
                    self.time_left = left;
                    false
                }
                None => true,
            }
        }

        fn pause(&mut self) {
            self.pauses += 1;
            assert!(self.pauses < 10_000, "end_tree waits without end");
        }
    }

    /// Each level of the tree comes up to the stub and dies: the
    /// grandchildren of a killed process too.
    #[test]
    fn the_end_of_the_orphans_reaches_each_level_of_the_tree() {
        let mut tree = ModelTree {
            children: vec![10, 11],
            below: vec![(10, vec![20, 21]), (21, vec![30])],
            time_left: 100,
            ..ModelTree::default()
        };
        assert_eq!(end_tree(&mut tree), OrphanEnd::Done);
        let mut reaped = tree.reaped.clone();
        reaped.sort_unstable();
        assert_eq!(reaped, [10, 11, 20, 21, 30]);
        assert!(tree.children.is_empty());
    }

    /// A child that does not die (an uninterruptible sleep) does not hold
    /// the stub without end: after the deadline, the result names the
    /// children that are left, and each other child is reaped.
    #[test]
    fn the_end_of_the_orphans_stops_at_the_deadline() {
        let mut tree = ModelTree {
            children: vec![10, 11],
            stuck: vec![11],
            time_left: 50,
            ..ModelTree::default()
        };
        assert_eq!(end_tree(&mut tree), OrphanEnd::Left(1));
        assert_eq!(tree.reaped, [10]);
        assert!(tree.killed.contains(&11));
        assert!(tree.pauses > 0, "the loop must pause between two reads");
    }

    /// An empty list ends at once, and a list that cannot be read ends
    /// with its own result.
    #[test]
    fn the_end_of_the_orphans_ends_on_an_empty_or_a_broken_list() {
        let mut empty = ModelTree::default();
        assert_eq!(end_tree(&mut empty), OrphanEnd::Done);
        assert!(empty.killed.is_empty());
        let mut broken = ModelTree {
            children: vec![10],
            read_error: true,
            ..ModelTree::default()
        };
        assert_eq!(end_tree(&mut broken), OrphanEnd::ReadFailed);
        assert!(broken.killed.is_empty());
    }

    #[test]
    fn decimal_writes_the_digits_of_a_number() {
        let mut buf = [0u8; 20];
        assert_eq!(decimal(0, &mut buf), b"0");
        assert_eq!(decimal(7, &mut buf), b"7");
        assert_eq!(decimal(4096, &mut buf), b"4096");
        assert_eq!(
            decimal(usize::MAX, &mut buf),
            usize::MAX.to_string().as_bytes()
        );
    }

    /// The file of a background process changes no more for `window`.
    fn quiet_for(path: &Path, window: std::time::Duration) -> bool {
        // Let the last write of a process that the stub just ended land.
        std::thread::sleep(std::time::Duration::from_millis(500));
        let first = std::fs::read_to_string(path).unwrap_or_default();
        let deadline = std::time::Instant::now() + window;
        while std::time::Instant::now() < deadline {
            if std::fs::read_to_string(path).unwrap_or_default() != first {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        true
    }

    /// Without a PID namespace (a container), no orphan of the command
    /// outlives it: the stub is a child subreaper, and it ends each orphan
    /// when the command exits. The test asks for the answer of a container
    /// (`TEST_NO_PID_NAMESPACE`), with FUSE areas (the stub serves the
    /// grafts) and without them (the stub only waits).
    #[test]
    #[serial]
    fn no_orphan_outlives_the_command_without_a_pid_namespace() -> TestResult {
        if check_available().is_err() || check_user_namespaces().is_err() {
            eprintln!("skip: no Landlock or no user namespaces");
            return Ok(());
        }
        TEST_NO_PID_NAMESPACE.with(|flag| flag.set(true));
        let result = (|| -> TestResult {
            for with_areas in [false, true] {
                for (name, body) in [
                    ("background", "sh \"$T/beat.sh\" &"),
                    ("double-fork", "( sh \"$T/beat.sh\" & ) &"),
                ] {
                    orphan_run(name, with_areas, body)?;
                }
            }
            Ok(())
        })();
        TEST_NO_PID_NAMESPACE.with(|flag| flag.set(false));
        result
    }

    /// One run of [`no_orphan_outlives_the_command_without_a_pid_namespace`].
    fn orphan_run(name: &str, with_areas: bool, body: &str) -> TestResult {
        let tmp = tempfile::tempdir()?;
        let base = std::fs::canonicalize(tmp.path())?;
        let (ws, area) = (base.join("ws"), base.join("area"));
        std::fs::create_dir(&ws)?;
        std::fs::create_dir(&area)?;
        let beat = ws.join("beat");
        std::fs::write(
            ws.join("beat.sh"),
            "i=0\nwhile [ $i -lt 300 ]; do\n  echo $i > \"$T/beat\"\n  sleep 0.1\n  i=$((i+1))\ndone\n",
        )?;
        let mut env = crate::build_env(&[]);
        env.insert("T".to_string(), ws.to_string_lossy().into_owned());
        let mut config = SandboxConfig::new(ws.clone(), crate::system_default_paths(), ws.clone())
            .with_env(env.clone())
            .with_network(NetworkMode::LocalhostOnly);
        config.file_areas = if with_areas {
            crate::FuseAreas::Listed(vec![area.clone()])
        } else {
            crate::FuseAreas::Listed(Vec::new())
        };
        // The command names its parent, waits until the background process
        // wrote its file one time and the test looked at the stub, and
        // exits with a code of its own.
        let script = format!(
            "echo $PPID > \"$T/ppid\"; {body} \
             while [ ! -f \"$T/beat\" ] || [ ! -f \"$T/go\" ]; do sleep 0.05; done; exit 3"
        );
        let args = vec!["-c".to_string(), script];
        let path_dirs = crate::resolve_path_directories();
        let spawned = spawn_linux(&config, "sh", &args, &env, &path_dirs)?;
        let mut child = spawned.child;
        let _files = spawned.files;
        let what = format!("{name} (FUSE areas: {with_areas})");
        // Without FUSE areas the stub stays in the user namespace of pent,
        // so the walk up the parents of a question stops at it (RN-31).
        // With FUSE areas it is the graft helper, which is not dumpable.
        let stub_ns = std::fs::read_link(format!("/proc/{}/ns/user", child.id()));
        std::fs::write(ws.join("go"), "")?;
        match (with_areas, stub_ns) {
            (false, Ok(ns)) => assert_eq!(
                ns,
                std::fs::read_link("/proc/self/ns/user")?,
                "{what}: the stub left the user namespace of pent"
            ),
            (true, Err(e)) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
            (_, other) => {
                return Err(format!("{what}: the namespace of the stub: {other:?}").into())
            }
        }
        let status = child.wait()?;
        assert_eq!(status.code(), Some(3), "{what}: the status of the command");
        // The positive controls: the run had no PID namespace, the stub
        // was the parent of the command, and the background process ran.
        let ppid = std::fs::read_to_string(ws.join("ppid"))?;
        assert_eq!(
            ppid.trim(),
            child.id().to_string(),
            "{what}: the stub is not the parent of the command"
        );
        assert!(beat.exists(), "{what}: the background process never ran");
        assert!(
            quiet_for(&beat, std::time::Duration::from_secs(3)),
            "{what}: a background process still wrote its file after the run"
        );
        Ok(())
    }

    /// A session for a test of the stub: a workspace `ws` with the script
    /// `beat.sh` (a background process that writes `beat` ten times in a
    /// second, for 30 s), and an area when `with_areas` is true.
    struct StubSession {
        _tmp: tempfile::TempDir,
        ws: PathBuf,
        config: SandboxConfig,
        env: std::collections::HashMap<String, String>,
    }

    impl StubSession {
        fn new(with_areas: bool) -> Result<Self, Box<dyn std::error::Error>> {
            let tmp = tempfile::tempdir()?;
            let base = std::fs::canonicalize(tmp.path())?;
            let (ws, area) = (base.join("ws"), base.join("area"));
            std::fs::create_dir(&ws)?;
            std::fs::create_dir(&area)?;
            std::fs::write(
                ws.join("beat.sh"),
                "i=0\nwhile [ $i -lt 300 ]; do\n  echo $i > \"$T/beat\"\n  sleep 0.1\n  i=$((i+1))\ndone\n",
            )?;
            let mut env = crate::build_env(&[]);
            env.insert("T".to_string(), ws.to_string_lossy().into_owned());
            let mut config =
                SandboxConfig::new(ws.clone(), crate::system_default_paths(), ws.clone())
                    .with_env(env.clone())
                    .with_network(NetworkMode::LocalhostOnly);
            config.file_areas = if with_areas {
                crate::FuseAreas::Listed(vec![area])
            } else {
                crate::FuseAreas::Listed(Vec::new())
            };
            Ok(Self {
                _tmp: tmp,
                ws,
                config,
                env,
            })
        }

        fn spawn(&self, script: &str) -> Result<Spawned, SandboxError> {
            let args = vec!["-c".to_string(), script.to_string()];
            let path_dirs = crate::resolve_path_directories();
            spawn_linux(&self.config, "sh", &args, &self.env, &path_dirs)
        }
    }

    /// Wait until `path` exists, for at most `limit`.
    fn wait_for_file(path: &Path, limit: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now() + limit;
        while std::time::Instant::now() < deadline {
            if path.exists() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        path.exists()
    }

    /// The children of `parent` and the state of each (`R`, `S`, `Z`, ...),
    /// from `/proc/<pid>/stat`. The file names the state and the parent
    /// also for a process that is not dumpable.
    fn children_of(parent: u32) -> Vec<(u32, char)> {
        let Ok(dir) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        dir.filter_map(|entry| {
            let pid: u32 = entry.ok()?.file_name().to_str()?.parse().ok()?;
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            let rest = stat.get(stat.rfind(')')?.checked_add(2)?..)?;
            let mut fields = rest.split(' ');
            let state = fields.next()?.chars().next()?;
            let ppid: u32 = fields.next()?.parse().ok()?;
            (ppid == parent).then_some((pid, state))
        })
        .collect()
    }

    /// Without a PID namespace, an orphan that ends during the run does not
    /// stay a zombie of the stub: the stub reaps it also while it serves
    /// the grafts. Each zombie would hold a PID until the end of the run.
    #[test]
    #[serial]
    fn the_stub_reaps_the_orphans_that_end_during_the_run() -> TestResult {
        if check_available().is_err() || check_user_namespaces().is_err() {
            eprintln!("skip: no Landlock or no user namespaces");
            return Ok(());
        }
        TEST_NO_PID_NAMESPACE.with(|flag| flag.set(true));
        let result = (|| -> TestResult {
            for with_areas in [false, true] {
                zombie_run(with_areas)?;
            }
            Ok(())
        })();
        TEST_NO_PID_NAMESPACE.with(|flag| flag.set(false));
        result
    }

    /// One run of [`the_stub_reaps_the_orphans_that_end_during_the_run`].
    fn zombie_run(with_areas: bool) -> TestResult {
        let session = StubSession::new(with_areas)?;
        let ws = &session.ws;
        // Each `( sleep 0.5 & )` leaves an orphan, which comes up to the
        // stub and ends after 0.5 s. The command runs until `go` exists.
        let script = "echo $$ > \"$T/cmd\"; i=0; \
             while [ $i -lt 40 ]; do ( sleep 0.5 & ); i=$((i+1)); done; \
             touch \"$T/ready\"; \
             while [ ! -f \"$T/go\" ]; do sleep 0.05; done; exit 0";
        let spawned = session.spawn(script)?;
        let mut child = spawned.child;
        let _files = spawned.files;
        let stub = child.id();
        let what = format!("FUSE areas: {with_areas}");
        let check = (|| -> TestResult {
            if !wait_for_file(&ws.join("ready"), std::time::Duration::from_secs(10)) {
                return Err(format!("{what}: the command never got ready").into());
            }
            let command: u32 = std::fs::read_to_string(ws.join("cmd"))?.trim().parse()?;
            // The positive control: the orphans are children of the stub.
            let orphans = children_of(stub)
                .iter()
                .filter(|(pid, _)| *pid != command)
                .count();
            assert!(orphans > 0, "{what}: no orphan came up to the stub");
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut zombies = usize::MAX;
            while std::time::Instant::now() < deadline {
                let children = children_of(stub);
                zombies = children.iter().filter(|(_, state)| *state == 'Z').count();
                let others = children.iter().filter(|(pid, _)| *pid != command).count();
                if others == 0 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            assert_eq!(zombies, 0, "{what}: the stub keeps zombies during the run");
            assert!(
                children_of(stub).iter().all(|(pid, _)| *pid == command),
                "{what}: the stub still has orphans after 5 s"
            );
            Ok(())
        })();
        std::fs::write(ws.join("go"), "")?;
        let status = child.wait()?;
        check?;
        assert!(
            status.success(),
            "{what}: the status of the command: {status:?}"
        );
        Ok(())
    }

    /// The `SIGTERM` of `request_end` ends the session also when the
    /// command ignores `SIGTERM`. Without a PID namespace, the stub sends
    /// `SIGKILL` to the command and ends each orphan before it exits. With
    /// a PID namespace, the outer stub sends `SIGKILL` to PID 1, and the
    /// kernel ends the namespace.
    #[test]
    #[serial]
    fn a_request_to_end_kills_the_command_and_the_orphans() -> TestResult {
        if check_available().is_err() || check_user_namespaces().is_err() {
            eprintln!("skip: no Landlock or no user namespaces");
            return Ok(());
        }
        if proc_isolation() == ProcIsolation::Private {
            for with_areas in [false, true] {
                end_request_run(with_areas)?;
            }
        } else {
            eprintln!("skip: no PID namespace here; only the case without one runs");
        }
        TEST_NO_PID_NAMESPACE.with(|flag| flag.set(true));
        let result = (|| -> TestResult {
            for with_areas in [false, true] {
                end_request_run(with_areas)?;
            }
            Ok(())
        })();
        TEST_NO_PID_NAMESPACE.with(|flag| flag.set(false));
        result
    }

    /// One run of [`a_request_to_end_kills_the_command_and_the_orphans`].
    fn end_request_run(with_areas: bool) -> TestResult {
        use std::os::unix::process::ExitStatusExt as _;
        let session = StubSession::new(with_areas)?;
        let ws = &session.ws;
        let script = "trap '' TERM; sh \"$T/beat.sh\" & \
             while [ ! -f \"$T/beat\" ]; do sleep 0.05; done; touch \"$T/ready\"; \
             while true; do sleep 0.1; done";
        let spawned = session.spawn(script)?;
        let mut child = spawned.child;
        let _files = spawned.files;
        let what = format!("FUSE areas: {with_areas}");
        if !wait_for_file(&ws.join("ready"), std::time::Duration::from_secs(10)) {
            child.kill()?;
            child.wait()?;
            return Err(format!("{what}: the command never got ready").into());
        }
        // A plain `SIGTERM` goes on to the command, which ignores it.
        // SAFETY: kill(2) on the PID of a child that nobody reaped.
        let pid = libc::pid_t::try_from(child.id())?;
        unsafe { libc::kill(pid, libc::SIGTERM) };
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(
            child.try_wait()?.is_none(),
            "{what}: a plain SIGTERM ended the run"
        );
        crate::request_end(child.id())?;
        let Some(status) = wait_with_limit(&mut child, std::time::Duration::from_secs(10))? else {
            child.kill()?;
            child.wait()?;
            return Err(format!("{what}: the run did not end after the request").into());
        };
        assert_eq!(status.signal(), Some(libc::SIGKILL), "{what}: {status:?}");
        assert!(
            quiet_for(&ws.join("beat"), std::time::Duration::from_secs(2)),
            "{what}: a background process still wrote its file after the end"
        );
        Ok(())
    }

    /// The status of `child` when it exits within `limit`, else `None`.
    fn wait_with_limit(
        child: &mut std::process::Child,
        limit: std::time::Duration,
    ) -> std::io::Result<Option<std::process::ExitStatus>> {
        let deadline = std::time::Instant::now() + limit;
        while std::time::Instant::now() < deadline {
            if let Some(status) = child.try_wait()? {
                return Ok(Some(status));
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        child.try_wait()
    }

    /// The environment variable that starts
    /// [`helper_stub_for_the_parent_death_test`] in a child process.
    const PARENT_DEATH_DIR: &str = "PENT_TEST_PARENT_DEATH_DIR";

    /// Without a PID namespace, the death of pent ends the command and its
    /// orphans: the parent-death signal of the stub is `SIGTERM`, and the
    /// stub ends the tree before it exits. A `SIGKILL` there would end the
    /// stub at once, and the orphans would live on.
    ///
    /// The parent-death signal comes when the process of pent dies, so a
    /// child process of the test plays pent
    /// ([`helper_stub_for_the_parent_death_test`]), and the test kills it.
    #[test]
    #[serial]
    fn the_death_of_pent_ends_the_orphans_without_a_pid_namespace() -> TestResult {
        if check_available().is_err() || check_user_namespaces().is_err() {
            eprintln!("skip: no Landlock or no user namespaces");
            return Ok(());
        }
        for with_areas in [false, true] {
            let tmp = tempfile::tempdir()?;
            let dir = std::fs::canonicalize(tmp.path())?;
            let mut pent = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "linux::tests::helper_stub_for_the_parent_death_test",
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(PARENT_DEATH_DIR, &dir)
                // The session of the helper lives in `dir`, so the end of
                // the test removes it.
                .env("TMPDIR", &dir)
                .env("PENT_TEST_WITH_AREAS", if with_areas { "1" } else { "0" })
                .stdout(std::process::Stdio::null())
                .spawn()?;
            let what = format!("FUSE areas: {with_areas}");
            let ready = wait_for_file(&dir.join("ready"), std::time::Duration::from_secs(20));
            pent.kill()?;
            pent.wait()?;
            if !ready {
                return Err(format!("{what}: the helper never got ready").into());
            }
            let ws = PathBuf::from(std::fs::read_to_string(dir.join("ready"))?);
            let command: libc::pid_t = std::fs::read_to_string(ws.join("cmd"))?.trim().parse()?;
            assert!(
                quiet_for(&ws.join("beat"), std::time::Duration::from_secs(2)),
                "{what}: a background process still wrote its file after the death of pent"
            );
            // SAFETY: kill(2) with signal 0 only asks whether the process is
            // there.
            let alive = unsafe { libc::kill(command, 0) } == 0;
            assert!(!alive, "{what}: the command lives after the death of pent");
        }
        Ok(())
    }

    /// The part of pent in [`the_death_of_pent_ends_the_orphans_without_a_pid_namespace`].
    /// It runs only in the child process of that test.
    #[test]
    #[ignore = "a helper process of another test"]
    fn helper_stub_for_the_parent_death_test() -> TestResult {
        let Some(dir) = std::env::var_os(PARENT_DEATH_DIR) else {
            return Ok(());
        };
        let dir = PathBuf::from(dir);
        let with_areas = std::env::var("PENT_TEST_WITH_AREAS").is_ok_and(|v| v == "1");
        TEST_NO_PID_NAMESPACE.with(|flag| flag.set(true));
        let session = StubSession::new(with_areas)?;
        let ws = session.ws.clone();
        let script = "echo $$ > \"$T/cmd\"; trap '' TERM; sh \"$T/beat.sh\" & \
             while true; do sleep 0.1; done";
        let spawned = session.spawn(script)?;
        let _files = spawned.files;
        let _child = spawned.child;
        if wait_for_file(&ws.join("beat"), std::time::Duration::from_secs(10))
            && wait_for_file(&ws.join("cmd"), std::time::Duration::from_secs(10))
        {
            std::fs::write(dir.join("ready"), ws.to_string_lossy().as_bytes())?;
        }
        // The test kills this process. The session must live until then.
        std::thread::sleep(std::time::Duration::from_secs(60));
        drop(session);
        Ok(())
    }

    /// `ProxyOnly` without privileges: the child makes the proxy listeners
    /// in its network namespace, and the parent receives them. The child
    /// reaches the proxy on 127.0.0.1:3128 and its DNS on 127.0.0.1:53, and
    /// it has no route to another address.
    #[test]
    #[serial]
    fn test_proxy_only_passes_the_listeners() -> TestResult {
        use std::io::Read as _;
        if check_available().is_err() || check_user_namespaces().is_err() {
            return Ok(());
        }
        let Some(bash) = which("bash") else {
            return Ok(()); // skip: the test uses /dev/tcp of bash
        };
        let dirs = make_test_dirs();
        let config = SandboxConfig::new(
            dirs.workspace.clone(),
            SandboxPaths::default(),
            dirs.workspace.clone(),
        )
        .with_network(NetworkMode::ProxyOnly {
            proxy_addr: crate::linux_proxynet::child_proxy_addr(),
            dns_port: crate::linux_proxynet::CHILD_DNS_PORT,
        });
        // The first connection succeeds. A connection to a public address
        // fails at once (no route), so the script then writes "isolated".
        let script = "exec 3<>/dev/tcp/127.0.0.1/3128 && printf ok >&3; \
                      if (exec 4<>/dev/tcp/192.0.2.1/80) 2>/dev/null; then printf leak >&3; \
                      else printf ' isolated' >&3; fi; \
                      read -r ns < /etc/resolv.conf; \
                      [ \"$ns\" = 'nameserver 127.0.0.1' ] && printf ' resolv' >&3; \
                      [ \"$HTTPS_PROXY\" = http://127.0.0.1:3128 ] && printf ' env' >&3";
        let (mut child, listeners) = spawn_with_landlock(
            &config,
            &bash.to_string_lossy(),
            &["-c".to_string(), script.to_string()],
            &std::collections::HashMap::new(),
            &test_path_dirs(&bash),
        )
        .map_err(|e| format!("spawn failed: {e:?}"))?;
        let listeners = listeners.ok_or("no proxy listeners")?;
        assert_eq!(listeners.dns_udp.local_addr()?.to_string(), "127.0.0.1:53");
        assert_eq!(listeners.dns_tcp.local_addr()?.to_string(), "127.0.0.1:53");
        let tcp = listeners.tcp.first().ok_or("no TCP listener")?;
        assert_eq!(tcp.local_addr()?.to_string(), "127.0.0.1:3128");
        let (mut conn, _) = tcp.accept()?;
        conn.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
        let mut got = String::new();
        conn.read_to_string(&mut got)?;
        assert!(child.wait()?.success());
        assert_eq!(got, "ok isolated resolv env");
        Ok(())
    }

    // ========================================================================
    // Test helpers
    // ========================================================================

    /// Find `name` in PATH (like `which`). Returns `None` if it is absent.
    fn which(name: &str) -> Option<PathBuf> {
        std::env::var_os("PATH").and_then(|path| {
            std::env::split_paths(&path)
                .map(|d| d.join(name))
                .find(|p| p.is_file())
        })
    }

    /// PATH-like directories for a test binary: its directory and the
    /// directory of its canonical target.
    fn test_path_dirs(bin: &Path) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = bin.parent().map(Path::to_path_buf).into_iter().collect();
        if let Some(real) = std::fs::canonicalize(bin)
            .ok()
            .and_then(|r| r.parent().map(Path::to_path_buf))
        {
            v.push(real);
        }
        v.push(PathBuf::from("/usr/bin"));
        v.push(PathBuf::from("/bin"));
        v
    }

    /// Without `pent run -w` the workspace is not in the base: no rule
    /// gives the working directory a right.
    #[test]
    fn a_run_with_no_workspace_gives_the_cwd_no_right() -> TestResult {
        // A directory outside each base path: a test directory below
        // `/tmp` would get the right of the temporary directory. The policy
        // keeps a rule only for a path that exists.
        let temp = tempfile::Builder::new()
            .prefix(".pent-test-ws-")
            .tempdir_in(env!("CARGO_MANIFEST_DIR"))?;
        let ws = std::fs::canonicalize(temp.path())?;
        let config = SandboxConfig::new(ws.clone(), SandboxPaths::default(), ws.clone());
        let file = ws.join("a.txt");
        let allows = |config: &SandboxConfig, needed: u64| {
            let mut policy = AccessPolicy::default();
            add_ruleset_rules(&mut policy, config, &[], &[], None);
            policy.rights(&file) & needed == needed
        };
        assert!(allows(&config, access::WRITE_FILE));
        let bare = config.with_workspace(None);
        assert!(!allows(&bare, access::READ_FILE));
        assert!(!allows(&bare, access::WRITE_FILE));
        Ok(())
    }

    /// The policy holds the same rights as the Landlock ruleset. Landlock
    /// checks a new or a removed entry on the parent directory.
    #[test]
    fn access_policy_holds_the_rights_of_landlock() -> TestResult {
        let dirs = make_test_dirs();
        let config = SandboxConfig::new(
            dirs.workspace.clone(),
            SandboxPaths {
                traversal: vec!["/".to_string()],
                read: vec!["/etc".to_string()],
                execute: Vec::new(),
                read_write: Vec::new(),
            },
            dirs.workspace.clone(),
        );
        let mut policy = AccessPolicy::default();
        add_ruleset_rules(&mut policy, &config, &[], &[], None);
        let ws = std::fs::canonicalize(&dirs.workspace)?;
        let allows = |path: &Path, needed: u64| policy.rights(path) & needed == needed;
        assert!(allows(Path::new("/etc/passwd"), access::READ_FILE));
        assert!(!allows(Path::new("/etc/passwd"), access::WRITE_FILE));
        // A new file in `/etc`, and a new and a removed file in the
        // workspace.
        assert!(!allows(Path::new("/etc"), access::MAKE_REG));
        assert!(allows(&ws, access::MAKE_REG));
        assert!(allows(&ws, access::REMOVE_FILE));
        // The traversal grant on / allows a directory listing, not a read.
        assert!(allows(Path::new("/var"), access::READ_DIR));
        assert!(!allows(Path::new("/var/x"), access::READ_FILE));
        assert!(!allows(Path::new("/var/x"), access::EXECUTE));
        Ok(())
    }
    /// SEC-3: in a FUSE area a rule on a path that is a file at the start
    /// gives only that path, as Landlock gives only the inode of the file.
    /// A directory that the program puts in its place gets no rights below
    /// it. A rule on a directory and a rule on a missing path (a subtree
    /// that the program may make) keep their trees.
    #[test]
    fn a_rule_on_a_file_gives_nothing_below_its_path_in_an_area() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let base = std::fs::canonicalize(tmp.path())?;
        let (file, dir, missing) = (base.join("f"), base.join("d"), base.join("m"));
        std::fs::write(&file, "")?;
        std::fs::create_dir(&dir)?;
        let policy = AccessPolicy::for_fuse()
            .with_rule(&file, access::ALL)
            .with_rule(&dir, access::ALL)
            .with_rule(&missing, access::ALL);
        // The program puts a directory where the file was.
        std::fs::remove_file(&file)?;
        std::fs::create_dir(&file)?;
        assert_eq!(policy.rights_in_area(&file, &[]), access::ALL);
        assert_eq!(policy.rights_in_area(&file.join("config"), &[]), 0);
        assert_eq!(policy.rights_in_area(&dir.join("x/y"), &[]), access::ALL);
        assert_eq!(policy.rights_in_area(&missing.join("x"), &[]), access::ALL);
        Ok(())
    }
}
