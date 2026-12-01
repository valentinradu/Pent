//! Sandbox configuration types.

use crate::{Mount, NetworkMode, SandboxPaths, SandboxSettings};
use std::collections::HashMap;
use std::num::NonZeroU16;
use std::path::PathBuf;

/// The TCP ports on the loopback of the host that the child can reach.
///
/// The child has its own network namespace, so it cannot reach a service on
/// the loopback of the host
/// (`127.0.0.1`, `::1`). This value opens such ports. A server that the
/// child itself runs on the loopback needs no rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalhostPorts {
    /// Only the ports in the list. An empty list opens no port.
    Listed(Vec<NonZeroU16>),
    /// Each port, except the control ports that the watch guard blocks
    /// ([`pent_profile::CONTROL_PORTS`]). Watch mode with an open network
    /// uses this value.
    All,
}

impl Default for LocalhostPorts {
    fn default() -> Self {
        Self::Listed(Vec::new())
    }
}

impl LocalhostPorts {
    /// Return true if the child can reach `port` on the loopback of the
    /// host. Port 0 is never reachable.
    #[must_use]
    pub fn permits(&self, port: u16) -> bool {
        let Some(port) = NonZeroU16::new(port) else {
            return false;
        };
        match self {
            Self::Listed(ports) => ports.contains(&port),
            Self::All => pent_profile::control_port(port.get()).is_none(),
        }
    }

    /// Return true if the watch guard blocks `port`: the value opens each
    /// port, and `port` is a control port. A listed control port is not
    /// guarded: the profile names it.
    #[must_use]
    pub fn guards(&self, port: u16) -> bool {
        matches!(self, Self::All) && pent_profile::control_port(port).is_some()
    }

    /// Return true if the value opens no port.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Listed(ports) if ports.is_empty())
    }
}

/// The directories that the FUSE server of pent covers in a sandbox with
/// enforcement.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum FuseAreas {
    /// Each directory outside the base: each directory below `/` that the
    /// base does not name and that holds no path of the base (`/home`,
    /// `/opt`, `/usr/local`, `/var/lib`, ...), and the home directory when
    /// no other area holds it. The default of `pent run`.
    #[default]
    OutsideBase,
    /// Only the directories of the list. Each one must exist. An empty
    /// list covers nothing.
    Listed(Vec<PathBuf>),
}

/// Platform-appropriate system-wide sandbox path defaults.
///
/// Provides sensible baseline access (system binaries, libraries, temp dirs)
/// that most processes need. Lives here rather than in `pent-settings` because
/// the content is platform-specific knowledge, not config-format knowledge.
#[must_use]
pub fn system_default_paths() -> SandboxPaths {
    SandboxPaths {
        traversal: vec!["/".to_string()],
        read: vec![
            "/usr/lib".to_string(),
            "/usr/share".to_string(),
            "/etc".to_string(),
        ],
        execute: vec![
            "/bin".to_string(),
            "/sbin".to_string(),
            "/usr/bin".to_string(),
            "/usr/sbin".to_string(),
        ],
        // The Landlock backend always grants the minimal device set
        // (`/dev/null`, `/dev/zero`, `/dev/tty`, `/dev/pts`, ... read-write
        // and `/dev/urandom`, ... read-only). Thus `/dev` is not in this list:
        // a read-write grant on all of `/dev` includes `/dev/shm` and
        // `/dev/mqueue`.
        read_write: vec!["/tmp".to_string()],
    }
}

/// Configuration for sandboxed process execution.
///
/// Specifies filesystem access, network mode, environment, and working directory.
#[derive(Debug, Clone)]
pub struct SandboxConfig {
    /// The workspace: read, write and exec for this run (`pent run -w`).
    /// `None` when the user gives no `-w`: the workspace is then not in the
    /// base, and an access to it needs a rule or a flag.
    pub workspace: Option<PathBuf>,

    /// Sandbox filesystem paths (traversal, read, execute, `read_write`).
    /// Applied by the Linux Landlock ruleset.
    pub paths: SandboxPaths,

    /// Additional mount points exposed inside the sandbox.
    /// Used by the Linux Landlock ruleset.
    pub mounts: Vec<Mount>,

    /// Filtered environment variables to pass to the process.
    pub env: HashMap<String, String>,

    /// Network isolation mode.
    pub network: NetworkMode,

    /// Working directory for the process.
    pub cwd: PathBuf,

    /// When true, skip filesystem enforcement (no Landlock, no overlayfs).
    /// Network isolation is unaffected.  Used by `--no-sandbox`.
    pub no_enforcement: bool,

    /// When true, record the accesses of the process tree next to the
    /// enforcement, and return them in [`crate::SandboxChild::events`].
    /// Used by `pent run --trace`.
    pub record_events: bool,

    /// The Unix socket paths that the child can connect to.
    ///
    /// Landlock does not control `connect(2)` on a Unix socket that has a
    /// path, so the supervisor makes each connection itself and gives the
    /// connected socket to the child. A path that is not in this list gets
    /// `EACCES`. An empty list permits no connection to a Unix socket.
    pub unix_sockets: Vec<PathBuf>,

    /// The TCP ports on the loopback of the host that the child can reach.
    ///
    /// The supervisor makes each such connection on the network of the host
    /// and gives the connected socket to the child. The default opens no
    /// port.
    pub localhost: LocalhostPorts,

    /// The decider of a connection to a Unix socket or to a port of the
    /// host that the lists above do not hold. The supervisor asks it in a
    /// worker thread, so one question does not stop the other calls.
    /// Without it, such a connection gets the refusal at once.
    pub decider: Option<std::sync::Arc<dyn AccessDecider>>,

    /// The directories that the FUSE server of pent covers. Landlock gives
    /// all rights on each one, and the server refuses each access that the
    /// grants of this config do not give. With an area, the program runs
    /// in a nested user namespace, and a helper grafts the real subtrees.
    /// Only a sandbox with enforcement uses them.
    pub file_areas: FuseAreas,

    /// The decider of a file access in a FUSE area that the grants of this
    /// config do not give. The FUSE server asks it in the thread of the
    /// request. Without it, such an access gets `EACCES`.
    pub file_decider: Option<std::sync::Arc<dyn AccessDecider>>,
}

/// Decides a connection that the lists of the sandbox do not hold: a Unix
/// socket or a port on the loopback of the host.
///
/// `pent run` gives its chain of deciders, which can ask pentd. The
/// supervisor calls it in a worker thread, and the call blocks until the
/// decision. The decider keeps to `deadline`, and it gives
/// [`pent_profile::Decision::Deny`] at the deadline.
pub trait AccessDecider: Send + Sync + std::fmt::Debug {
    /// The decision of `request` with no question (a rule, a flag, an
    /// answer of this run), or `None` when only a question can decide it.
    /// The supervisor calls it in its own thread, so it must not wait.
    fn known(&self, request: &pent_profile::Request) -> Option<pent_profile::Decision>;

    /// Decide `request` of the process `caller`, and wait at most
    /// `deadline`. The decider reads the facts of `caller` only when it
    /// asks a question.
    fn decide(
        &self,
        caller: &crate::Caller,
        request: pent_profile::Request,
        deadline: std::time::Duration,
    ) -> pent_profile::Decision;

    /// Return true if `path` is in the pent class: the program gets
    /// `ENOENT` for it, and no answer opens it. The default hides nothing.
    fn hidden(&self, path: &std::path::Path) -> bool {
        let _ = path; // The default hides nothing, so it needs no path.
        false
    }

    /// The plan of a graft of `target`: `None` for no graft, or the holes
    /// of the graft, as absolute paths below the width. A graft gives each
    /// path below it with no question, so the width must hold no file of
    /// pent and no deny rule, and each sensitive location in it must be a
    /// hole, which FUSE keeps serving. The default allows no graft; FUSE
    /// then serves each access.
    fn graft_plan(&self, target: &pent_profile::Target) -> Option<Vec<std::path::PathBuf>> {
        let _ = target; // The default allows no graft, so it needs no target.
        None
    }

    /// [`AccessDecider::decide`], and the target of the rule or the answer
    /// that allowed the access, for a graft of its width. The default gives
    /// no target.
    fn decide_target(
        &self,
        caller: &crate::Caller,
        request: pent_profile::Request,
        deadline: std::time::Duration,
    ) -> (pent_profile::Decision, Option<pent_profile::Target>) {
        (self.decide(caller, request, deadline), None)
    }
}

impl SandboxConfig {
    /// Create a new sandbox config with default network mode (`Blocked`).
    ///
    /// # Arguments
    /// * `workspace` - Workspace directory (read-write). Use
    ///   [`SandboxConfig::with_workspace`] for a run with no workspace.
    /// * `paths` - Sandbox filesystem paths
    /// * `cwd` - Working directory
    #[must_use]
    pub fn new(workspace: PathBuf, paths: SandboxPaths, cwd: PathBuf) -> Self {
        Self {
            workspace: Some(workspace),
            paths,
            mounts: Vec::new(),
            env: HashMap::new(),
            network: NetworkMode::default(),
            cwd,
            no_enforcement: false,
            record_events: false,
            unix_sockets: Vec::new(),
            localhost: LocalhostPorts::default(),
            decider: None,
            file_areas: FuseAreas::default(),
            file_decider: None,
        }
    }

    /// Set the environment variables.
    #[must_use]
    pub fn with_env(mut self, env: HashMap<String, String>) -> Self {
        self.env = env;
        self
    }

    /// Set the network mode.
    #[must_use]
    pub const fn with_network(mut self, network: NetworkMode) -> Self {
        self.network = network;
        self
    }

    /// Set the workspace, or `None` for a run with no workspace.
    #[must_use]
    pub fn with_workspace(mut self, workspace: Option<PathBuf>) -> Self {
        self.workspace = workspace;
        self
    }

    /// Add an additional mount point (used by Linux Landlock).
    #[must_use]
    pub fn with_mount(mut self, mount: Mount) -> Self {
        self.mounts.push(mount);
        self
    }

    /// Disable filesystem enforcement (no Landlock, no overlayfs).
    #[must_use]
    pub const fn with_no_enforcement(mut self) -> Self {
        self.no_enforcement = true;
        self
    }

    /// Build a `SandboxConfig` from the global `SandboxSettings` (the
    /// mounts) and the paths of a profile. The profile paths merge on top of
    /// [`system_default_paths()`]. `workspace` is `None` for a run with no
    /// workspace.
    #[must_use]
    pub fn from_sandbox_settings(
        settings: SandboxSettings,
        profile_paths: SandboxPaths,
        workspace: Option<PathBuf>,
        cwd: PathBuf,
    ) -> Self {
        let paths = system_default_paths().merge(profile_paths);
        let mut cfg = Self::new(cwd.clone(), paths, cwd).with_workspace(workspace);
        for mount in settings.mounts {
            cfg.mounts.push(mount);
        }
        cfg
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sandbox_config_new() {
        let config = SandboxConfig::new(
            PathBuf::from("/workspace"),
            SandboxPaths::default(),
            PathBuf::from("/workspace"),
        );

        assert_eq!(config.workspace, Some(PathBuf::from("/workspace")));
        assert_eq!(config.network, NetworkMode::Blocked);
    }

    #[test]
    fn test_sandbox_config_builder() {
        let mut env = HashMap::new();
        env.insert("PATH".to_string(), "/usr/bin".to_string());

        let paths = SandboxPaths {
            traversal: vec!["/".to_string()],
            read: vec!["/usr/lib".to_string()],
            execute: vec![],
            read_write: vec!["/tmp".to_string()],
        };

        let config = SandboxConfig::new(
            PathBuf::from("/workspace"),
            paths,
            PathBuf::from("/workspace"),
        )
        .with_network(NetworkMode::LocalhostOnly)
        .with_env(env);

        assert_eq!(config.network, NetworkMode::LocalhostOnly);
        assert!(config.env.contains_key("PATH"));
        assert_eq!(config.paths.traversal, vec!["/"]);
    }

    #[test]
    fn test_sandbox_config_with_mount() {
        let config = SandboxConfig::new(
            PathBuf::from("/workspace"),
            SandboxPaths::default(),
            PathBuf::from("/workspace"),
        )
        .with_mount(Mount {
            path: PathBuf::from("/opt/tools"),
            readonly: true,
        });

        assert_eq!(config.mounts.len(), 1);
        assert_eq!(config.mounts[0].path, PathBuf::from("/opt/tools"));
        assert!(config.mounts[0].readonly);
    }

    #[test]
    fn localhost_ports_permit_only_their_ports() {
        let none = LocalhostPorts::default();
        assert!(none.is_empty());
        assert!(!none.permits(5432));
        let listed = LocalhostPorts::Listed(vec![NonZeroU16::MIN.saturating_add(5431)]);
        assert!(!listed.is_empty());
        assert!(listed.permits(5432));
        assert!(!listed.permits(5433));
        assert!(LocalhostPorts::All.permits(1));
        assert!(!LocalhostPorts::All.permits(0));
        // The watch guard keeps the control ports closed, but a profile can
        // name one.
        assert!(!LocalhostPorts::All.permits(2375));
        assert!(LocalhostPorts::All.guards(2375));
        assert!(!LocalhostPorts::All.guards(5432));
        let docker = LocalhostPorts::Listed(vec![NonZeroU16::MIN.saturating_add(2374)]);
        assert!(docker.permits(2375));
        assert!(!docker.guards(2375));
        assert!(!LocalhostPorts::All.is_empty());
    }
}
