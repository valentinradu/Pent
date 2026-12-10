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
//! `<workspace>/.pent` read-only.
//!
//! The PID namespace holds a private `proc` mount, so the child sees only
//! the processes of the sandbox, and no background process of the sandbox
//! outlives the command. `unshare(CLONE_NEWPID)` does not move the caller,
//! so the `pre_exec` hook forks twice; see
//! [`fork_pid_namespace`](pid_namespace::fork_pid_namespace).
//!
//! The two go together, and not every host gives them. In a container the
//! kernel refuses a new `proc` mount, because the runtime hides a part of
//! `/proc`. [`proc_isolation`] probes this one time before the first
//! `unshare`. Where the answer is [`ProcIsolation::Shared`], pent runs the
//! command without the PID namespace and names what the command can see.
//! There the first fork of the `pre_exec` hook stays as a stub that is a
//! child subreaper. When the command exits, the stub ends each orphan of
//! the tree; see [`fork_stub`](stub::fork_stub).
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
//! [`PRIVATE_DIRS`](private::PRIVATE_DIRS)), and pent binds back only the
//! paths that the session needs: the workspace, the data directory, the
//! working directory, each configured path, each directory of `PATH` inside
//! a system path, and the system paths of
//! [`PRIVATE_KEEP`](private::PRIVATE_KEEP). See
//! [`plan_private_dirs`](private::plan_private_dirs).
//!
//! # Limits
//!
//! Landlock (ABI v6 and earlier) does not control `connect(2)` on Unix
//! sockets that have a path. A sandboxed process can connect to a socket file
//! that it finds, if the socket is not hidden by a mount. The private
//! directories above hide the sockets under `/tmp`, `/var/tmp` and `/run`.
//! A socket in the home directory needs a mask (see
//! [`HOME_AGENT_SOCKETS`](pent_rules::HOME_AGENT_SOCKETS)),
//! and a socket that the profile names stays reachable. The full fix is a
//! `connect(2)` filter in the supervisor.

mod areas;
mod base;
mod binds;
mod child;
mod machine_id;
mod masks;
mod mounts;
mod namespaces;
mod orphans;
mod pid_namespace;
mod private;
mod probe;
mod procfs;
mod raw;
mod recorder;
mod resolv;
mod ruleset;
mod spawn;
mod stub;
mod supervisor;

pub(crate) use areas::default_fuse_areas;
pub(crate) use base::base_path_dirs;
pub use namespaces::check_user_namespaces;
pub(crate) use private::{private_dir_paths, private_roots};
pub use probe::proc_isolation;
pub use procfs::{ProcDenial, ProcIsolation};
#[cfg(test)]
pub(crate) use raw::write_proc_file;
pub use ruleset::check_available;
pub(crate) use ruleset::AccessPolicy;
pub(crate) use spawn::spawn_linux;
pub use supervisor::request_end;

#[cfg(test)]
mod tests;
