//! Sandbox configuration types.

use crate::{NetworkMode, SandboxPaths};
use pent_rules::LocalhostPorts;
use pent_settings::{Mount, SandboxSettings};
use std::collections::HashMap;
use std::path::PathBuf;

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

    /// When true, skip filesystem enforcement (no Landlock, no FUSE).
    /// Network isolation is unaffected.  Used by `--no-sandbox`.
    pub no_enforcement: bool,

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
/// decision. A question has no deadline: the decider waits until the
/// answer, or until the [`Waiter`] says that the caller stopped to wait.
pub trait AccessDecider: Send + Sync + std::fmt::Debug {
    /// The decision of `request` with no question (a rule, a flag, an
    /// answer of this run), or `None` when only a question can decide it.
    /// The supervisor calls it in its own thread, so it must not wait.
    fn known(&self, request: &pent_rules::Request) -> Option<pent_rules::Decision>;

    /// Decide `request` of the process `caller`. The decider reads the
    /// facts of `caller` only when it asks a question. `None` when
    /// `waiter` says that the caller stopped to wait first: then the
    /// question stays open, and its answer applies to the next access.
    fn decide(
        &self,
        caller: &crate::Caller,
        request: pent_rules::Request,
        waiter: &Waiter<'_>,
    ) -> Option<pent_rules::Decision>;

    /// Return true if `path` is in the pent class: the program gets
    /// `ENOENT` for it, and no answer opens it. The default hides nothing.
    fn hidden(&self, path: &std::path::Path) -> bool {
        let _ = path; // The default hides nothing, so it needs no path.
        false
    }

    /// Return true if a write of `path` is in the normal class. The FUSE
    /// server lets a temporary sibling take the answer of its target only
    /// then: a sibling in the guard list (`evil.pth` next to `evil`) or in
    /// the pent class asks as itself. The default knows no class, so no
    /// sibling takes an answer.
    fn normal_write(&self, path: &std::path::Path) -> bool {
        let _ = path; // The default knows no class, so it needs no path.
        false
    }

    /// Return true if a directory that moves from `from` to `to` can carry
    /// a name of the guard list that its own class does not show: the two
    /// places are not inside the same directories whose rules match file
    /// names at any depth (`*.pth` in `~/.local/lib`). The FUSE server
    /// gives `EXDEV` to such a rename of a directory, so a tool copies each
    /// file, and each one asks as itself. The default knows no class and
    /// says true.
    fn moves_guard(&self, from: &std::path::Path, to: &std::path::Path) -> bool {
        let _ = (from, to); // The default knows no class, so it needs no path.
        true
    }

    /// The plan of a graft of `target`: `None` for no graft, or the holes
    /// of the graft, as absolute paths below the width. A graft gives each
    /// path below it with no question, so the width must hold no file of
    /// pent and no deny rule, and each sensitive location in it must be a
    /// hole, which FUSE keeps serving. The default allows no graft; FUSE
    /// then serves each access.
    fn graft_plan(&self, target: &pent_rules::Target) -> Option<Vec<std::path::PathBuf>> {
        let _ = target; // The default allows no graft, so it needs no target.
        None
    }

    /// [`AccessDecider::decide`], and the target of the rule or the answer
    /// that allowed the access, for a graft of its width. The default gives
    /// no target.
    fn decide_target(
        &self,
        caller: &crate::Caller,
        request: pent_rules::Request,
        waiter: &Waiter<'_>,
    ) -> Option<(pent_rules::Decision, Option<pent_rules::Target>)> {
        self.decide(caller, request, waiter).map(|d| (d, None))
    }
}

/// The caller of a question, as the decider sees it while the question
/// waits: the decider asks it from time to time whether the caller still
/// waits.
pub struct Waiter<'a> {
    /// Return true when the caller stopped to wait.
    gone: &'a dyn Fn() -> bool,
}

/// The check of a caller that pent cannot see: it always waits.
const fn never_gone() -> bool {
    false
}

impl<'a> Waiter<'a> {
    /// A caller that stopped to wait when `gone` returns true.
    #[must_use]
    pub const fn new(gone: &'a dyn Fn() -> bool) -> Self {
        Self { gone }
    }

    /// A caller that pent cannot check: it waits until the decision.
    #[must_use]
    pub const fn patient() -> Waiter<'static> {
        Waiter { gone: &never_gone }
    }

    /// Return true when the caller stopped to wait.
    #[must_use]
    pub fn gone(&self) -> bool {
        (self.gone)()
    }
}

impl std::fmt::Debug for Waiter<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Waiter").finish_non_exhaustive()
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

    /// Add an additional mount point (used by Linux Landlock). Only the
    /// tests use it: `from_sandbox_settings` adds the mounts of the
    /// settings.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_mount(mut self, mount: Mount) -> Self {
        self.mounts.push(mount);
        self
    }

    /// Disable filesystem enforcement (no Landlock, no FUSE).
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
}
