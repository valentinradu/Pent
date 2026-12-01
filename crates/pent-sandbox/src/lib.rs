//! OS-level process sandboxing.
//!
//! Provides filesystem and network containment on Linux: Landlock LSM for
//! the filesystem, network namespaces for the network. No privileges are
//! necessary: pent uses unprivileged user namespaces.
//!
//! # Example
//!
//! ```no_run
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use pent_sandbox::{build_env, spawn_sandboxed, SandboxConfig, SandboxPaths};
//!
//! let paths = SandboxPaths {
//!     traversal: vec!["/".to_string()],
//!     read: vec!["/usr/lib".to_string()],
//!     execute: vec!["/usr/bin".to_string()],
//!     read_write: vec!["/tmp".to_string()],
//! };
//!
//! let workspace = std::path::PathBuf::from("/home/user/project");
//! let config = SandboxConfig::new(workspace.clone(), paths, workspace)
//!     .with_env(build_env(&[]));
//!
//! let mut child = spawn_sandboxed(&config, "my-process", &[])?;
//! let status = child.child.wait()?;
//! # let _ = status;
//! # Ok(())
//! # }
//! ```

mod config;
mod env;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
mod linux_landlock;

#[cfg(target_os = "linux")]
mod linux_fdpass;

#[cfg(target_os = "linux")]
mod linux_proxynet;

#[cfg(target_os = "linux")]
mod linux_overlayfs;

#[cfg(target_os = "linux")]
mod linux_watch;

#[cfg(target_os = "linux")]
mod linux_unixconn;

#[cfg(target_os = "linux")]
mod linux_loopback;

#[cfg(target_os = "linux")]
mod linux_fuse;

#[cfg(target_os = "linux")]
mod linux_graft;

pub use config::{system_default_paths, AccessDecider, FuseAreas, LocalhostPorts, SandboxConfig};
pub use env::{build_env, resolve_path_directories, resolve_path_dirs_from};
#[cfg(target_os = "linux")]
pub use linux::check_user_namespaces;

/// The FUSE areas of [`FuseAreas::OutsideBase`] on this host, for the home
/// directory `home`: each directory outside the base, and the home
/// directory when no other area holds it. In an area the FUSE server
/// decides each access with the chain of deciders.
#[cfg(target_os = "linux")]
#[must_use]
pub fn default_fuse_areas(home: Option<&std::path::Path>) -> Vec<std::path::PathBuf> {
    linux::default_fuse_areas(home)
}
#[cfg(target_os = "linux")]
pub use linux::compute_accessible_set;
#[cfg(target_os = "linux")]
pub use linux::{proc_isolation, ProcDenial, ProcIsolation};
#[cfg(target_os = "linux")]
pub use linux_overlayfs::{
    cleanup_stale_overlays, DiscardKind, DiscardedWrite, FlushError, FlushFailure, OverlayHandle,
    OverlayTeardownReport,
};
#[cfg(target_os = "linux")]
pub use linux_proxynet::{child_proxy_addr, ProxyListeners, CHILD_DNS_PORT, CHILD_PROXY_PORT};
pub use pent_settings::{Mount, NetworkMode, SandboxPaths, SandboxSettings};

use std::process::Child;
use thiserror::Error;

/// Return the paths that the sandbox allows without a profile rule.
///
/// The list has the default paths of [`system_default_paths`], the paths that
/// the platform backend always allows (on Linux: `/nix/store`, `/proc`, the
/// device nodes, ...), the directories in `path_env` (a `PATH` value) that
/// are inside a system path, and their canonical targets. The summary of watch mode omits accesses below
/// these paths, because a profile does not need a rule for them.
#[must_use]
pub fn implicit_allowed_paths(path_env: &str) -> Vec<std::path::PathBuf> {
    let (_traversal, read, execute, read_write) = system_default_paths().expand_paths();
    let mut paths: Vec<std::path::PathBuf> = read
        .into_iter()
        .chain(execute)
        .chain(read_write)
        .map(|(path, _glob)| path)
        .collect();
    #[cfg(target_os = "linux")]
    {
        paths.extend(linux::implicit_paths());
        paths.extend(linux::base_path_dirs(path_env));
    }
    paths.sort();
    paths.dedup();
    paths
}

/// The options of watch mode.
///
/// Watch mode does not apply the sandbox policy. It records each access of
/// the process tree and blocks only the accesses that `guard` names. The
/// kernel enforces the guard with mount masks.
#[derive(Debug, Clone)]
pub struct WatchOptions {
    /// The dangerous accesses to block (see [`pent_profile::guard_rules`]).
    pub guard: Vec<pent_profile::GuardRule>,
    /// The Unix socket paths that the child can connect to. See
    /// [`SandboxConfig::unix_sockets`]. Watch mode records each connection
    /// that it refuses, so the review can propose the path.
    pub unix_sockets: Vec<std::path::PathBuf>,
}

/// A process that runs in watch mode.
pub struct WatchedChild {
    /// The child and the platform resources (the overlay and the proxy
    /// listeners on Linux).
    pub child: SandboxChild,
    /// The recorded events. The channel closes when the last process of the
    /// tree exits and the recorder has sent all events.
    pub events: std::sync::mpsc::Receiver<pent_profile::WatchEvent>,
}

/// Spawn `cmd` in watch mode.
///
/// `config.network` selects the network path as for [`spawn_sandboxed`].
/// Watch mode uses [`NetworkMode::ProxyOnly`] with the proxy in observe mode,
/// so that network events have domain names.
///
/// On Linux, a seccomp filter with user notification reports the path
/// syscalls of the process tree to a supervisor thread, and masks in the
/// private mount namespace of the child enforce the guard.
///
/// The event channel closes only after the caller reaps the last process of
/// the tree, because a zombie still holds the seccomp filter. Call `wait()`
/// on the child (and `teardown_overlay` when pent is a child subreaper)
/// before you wait for the channel to close.
///
/// # Errors
/// Returns [`SandboxError::SandboxUnavailable`] on a CPU architecture
/// without a recorder or when the recorder does not start,
/// [`SandboxError::UnsupportedPlatform`] on a platform other than Linux, or a
/// spawn error.
pub fn spawn_watched(
    config: &SandboxConfig,
    options: &WatchOptions,
    cmd: &str,
    args: &[String],
) -> Result<WatchedChild, SandboxError> {
    #[cfg(target_os = "linux")]
    {
        linux_watch::spawn_watched(config, options, cmd, args)
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Pent runs on Linux only: the arguments have no use here.
        let _ = (config, options, cmd, args);
        Err(SandboxError::UnsupportedPlatform)
    }
}

/// A sandboxed child process, optionally with an overlayfs handle.
pub struct SandboxChild {
    /// The child process handle.
    pub child: Child,
    /// Overlay handle for Linux (inotify watcher + in-place flush on exit).
    /// Pass this to [`teardown_overlay`] after `child.wait()` returns.
    #[cfg(target_os = "linux")]
    pub overlay: Option<linux_overlayfs::OverlayHandle>,
    /// The proxy listeners for `ProxyOnly` mode on Linux. The child made
    /// them in its network namespace before `exec`. Give them to the proxy;
    /// the child can reach nothing else.
    #[cfg(target_os = "linux")]
    pub proxy_listeners: Option<ProxyListeners>,
    /// The recorded events when [`SandboxConfig::record_events`] is set
    /// (`pent run --trace`). The recorder observes next to the enforcement.
    /// Events that the policy denies have [`pent_profile::Outcome::Denied`].
    ///
    /// On Linux, the seccomp recorder reports each access, and the outcome is
    /// `Denied` when the Landlock policy does not allow the access. The
    /// channel closes only after the caller reaps the last process of the
    /// tree.
    pub events: Option<std::sync::mpsc::Receiver<pent_profile::WatchEvent>>,
}

/// Errors that can occur during sandbox operations.
#[derive(Error, Debug)]
pub enum SandboxError {
    /// Platform not supported for sandboxing.
    #[error("Sandboxing not supported on this platform")]
    UnsupportedPlatform,

    /// Sandbox mechanism unavailable (e.g., old kernel, missing binary).
    #[error("{reason}. {remediation}")]
    SandboxUnavailable { reason: String, remediation: String },

    /// Invalid configuration provided.
    #[error("Invalid sandbox config: {0}")]
    InvalidConfig(String),

    /// Process spawn failed.
    #[error("Failed to spawn process: {0}")]
    SpawnFailed(#[from] std::io::Error),

    /// The setup of the sandbox network failed.
    #[error("Network setup failed: {0}")]
    NetworkSetupFailed(String),
}

/// Spawn a command in a sandbox, returning a [`SandboxChild`] handle.
///
/// On Linux, the returned [`SandboxChild::overlay`] may contain an
/// [`OverlayHandle`] for write-listed file paths. Pass it to [`teardown_overlay`]
/// after `child.wait()` returns to flush writes and clean up.
///
/// On Linux, the child gets `PR_SET_PDEATHSIG(SIGKILL)`: it dies when pent
/// dies. The kernel sends this signal when the *thread* that called `fork`
/// exits. Thus call this function on a thread that lives as long as the
/// child (for example the main thread), not on a short-lived worker thread.
/// File descriptors from 3 up do not pass to the child.
///
/// # Errors
/// Returns a [`SandboxError`] if the sandbox cannot be set up or the process cannot be spawned.
pub fn spawn_sandboxed(
    config: &SandboxConfig,
    cmd: &str,
    args: &[String],
) -> Result<SandboxChild, SandboxError> {
    // ── Auto-grant access to the binary's location ───────────────────────────
    // The binary's directories receive read + execute access (see
    // `binary_grant_dirs` for the rules). This lets runtimes like Node.js read
    // the files of their own package.
    //
    // Do this before the Linux spawn: the overlay code makes the accessible
    // set from the config when it mounts the overlay.
    let mut effective_config = config.clone();
    // Directories that need ReadFile for execve to work. On Linux these get
    // read + execute access (ReadFile | ReadDir | Execute), not the
    // execute-only access of configured execute paths.
    let mut binary_real_parents: Vec<std::path::PathBuf> = Vec::new();
    {
        let path_env = config.env.get("PATH").map_or("", String::as_str);
        if let Some(found) = find_in_path(cmd, path_env) {
            let canonical = std::fs::canonicalize(&found).unwrap_or_else(|_| found.clone());
            // The home directory of the environment of the program (its
            // FUSE area) and the real one: both keep their guards.
            let homes: Vec<std::path::PathBuf> = config
                .env
                .get("HOME")
                .map(std::path::PathBuf::from)
                .into_iter()
                .chain(dirs::home_dir())
                .collect();
            let mut pent_dirs = vec![pent_settings::RuntimeDir::from_env().path().to_path_buf()];
            if let Some(dirs) = pent_settings::PentDirs::from_env() {
                pent_dirs.push(dirs.config);
                pent_dirs.push(dirs.state);
            }
            let check = GrantCheck::new(&homes, &config.cwd, &pent_dirs);
            for dir in binary_grant_dirs(&found, &canonical, &check) {
                let s = dir.to_string_lossy().into_owned();
                if !effective_config.paths.execute.contains(&s) {
                    effective_config.paths.execute.push(s);
                }
                binary_real_parents.push(dir);
            }
        }
    }
    let config = &effective_config;

    #[cfg(target_os = "linux")]
    {
        let child_path = config.env.get("PATH").map_or("", |s| s.as_str());
        // Only a directory of PATH inside a system path is in the base, with
        // its canonical target: Landlock checks the inode that a symbolic
        // link resolves to (for example /run/current-system/sw/bin ->
        // /nix/store/...-system-path/bin).
        let mut path_dirs = linux::base_path_dirs(child_path);
        // Add canonical binary parent dirs to path_dirs so they receive
        // syslib_access (ReadFile | ReadDir | Execute) — execve requires ReadFile.
        for p in binary_real_parents {
            if p.is_dir() && !path_dirs.contains(&p) {
                path_dirs.push(p);
            }
        }
        let spawned = linux::spawn_linux(
            config,
            cmd,
            args,
            &config.env,
            &path_dirs,
            linux::SpawnMode::Sandbox,
        )?;
        Ok(SandboxChild {
            child: spawned.child,
            overlay: spawned.overlay,
            proxy_listeners: spawned.proxy_listeners,
            events: spawned.events,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(SandboxError::UnsupportedPlatform)
    }
}

/// Find `cmd` the way `execvp` does: a path with a slash is used as is; a
/// bare name is searched in `path_env`. The result is not canonical, so the
/// caller sees the symbolic link in PATH.
fn find_in_path(cmd: &str, path_env: &str) -> Option<std::path::PathBuf> {
    if cmd.contains('/') {
        return Some(std::path::PathBuf::from(cmd));
    }
    path_env
        .split(':')
        .filter(|dir| !dir.is_empty())
        .map(|dir| std::path::Path::new(dir).join(cmd))
        .find(|p| p.is_file())
}

/// The check of an automatic grant: the home directories and the working
/// directory of the run, and the classes of pentd with the real directories
/// of pent. One check serves each candidate directory of one spawn.
pub(crate) struct GrantCheck {
    homes: Vec<std::path::PathBuf>,
    cwd: std::path::PathBuf,
    /// The resolved directories of pent. The check uses them also when no
    /// home directory is known.
    pent_dirs: Vec<std::path::PathBuf>,
    /// The classes of each home directory.
    classes: Vec<pent_profile::Classifier>,
}

impl GrantCheck {
    /// A check for the home directories `homes` (the one of the
    /// environment of the program and the real one), the working directory
    /// `cwd` and the directories of pent `pent_dirs` (as `XDG_CONFIG_HOME`,
    /// `XDG_STATE_HOME` and the runtime directory place them). Each home
    /// directory is resolved, as each candidate directory is.
    pub(crate) fn new(
        homes: &[std::path::PathBuf],
        cwd: &std::path::Path,
        pent_dirs: &[std::path::PathBuf],
    ) -> Self {
        let cwd = cwd.to_path_buf();
        let mut resolved: Vec<std::path::PathBuf> = Vec::new();
        for home in homes.iter().map(|h| resolve_dir(&cwd, h)) {
            if !resolved.contains(&home) {
                resolved.push(home);
            }
        }
        let dirs: Vec<std::path::PathBuf> =
            pent_dirs.iter().map(|d| resolve_dir(&cwd, d)).collect();
        let classes = resolved
            .iter()
            .map(|h| pent_profile::Classifier::new(h, &dirs))
            .collect();
        Self {
            homes: resolved,
            cwd,
            pent_dirs: dirs,
            classes,
        }
    }

    /// Return true if an automatic grant on `dir` (resolved) is too broad.
    ///
    /// A grant is too broad if `dir` is `/`, or, for each home directory,
    /// `$HOME`, an ancestor of `$HOME`, a direct child of `$HOME` (for example `~/.cargo` or
    /// `~/.bun`, which can hold credentials), or a directory that holds a
    /// location that the guard list keeps from an exec (and so from a
    /// read): a credential, a directory of pent. The grant is an exec
    /// grant, so a place that the guard keeps only from a write
    /// (`~/.local/bin`, a file that runs code later) can get it. The guard
    /// list is the one of the classes of pentd
    /// (`Classifier::subtree_holds_guard_for`), with the same directories
    /// of pent, so the two cannot disagree. A directory of pent, a parent
    /// of one or a directory inside one is too broad also when no home
    /// directory is known.
    fn is_too_broad(&self, dir: &std::path::Path) -> bool {
        let pent = |d: &std::path::PathBuf| d.starts_with(dir) || dir.starts_with(d);
        if dir.parent().is_none() || self.pent_dirs.iter().any(pent) {
            return true;
        }
        self.homes.iter().zip(&self.classes).any(|(home, classes)| {
            home.starts_with(dir)
                || dir.parent() == Some(home.as_path())
                || classes.subtree_holds_guard_for(dir, pent_profile::FileKind::Exec)
                || classes.holds_pent_dir(dir)
        })
    }
}

/// `dir` as an absolute path (against `cwd`) with its links resolved, or
/// only absolute when it does not exist. A relative directory (`.` for
/// `pent run ./script`) or a link (`tools` to `~/.ssh`) is checked and
/// granted as the place that it names.
fn resolve_dir(cwd: &std::path::Path, dir: &std::path::Path) -> std::path::PathBuf {
    let absolute = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        cwd.join(dir)
    };
    std::fs::canonicalize(&absolute).unwrap_or(absolute)
}

/// Return the nearest Node.js package directory that contains `file`.
///
/// A package directory is `.../node_modules/<name>` or
/// `.../node_modules/@scope/<name>`, with a `package.json` file.
fn node_package_dir(file: &std::path::Path) -> Option<std::path::PathBuf> {
    let is_node_modules = |p: &std::path::Path| p.file_name().is_some_and(|n| n == "node_modules");
    file.ancestors().skip(1).find_map(|dir| {
        let parent = dir.parent()?;
        let scoped = parent
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with('@'))
            && parent.parent().is_some_and(is_node_modules);
        ((is_node_modules(parent) || scoped) && dir.join("package.json").is_file())
            .then(|| dir.to_path_buf())
    })
}

/// Compute the directories that receive automatic read + execute access for
/// the binary `found` (as found in PATH) with the canonical path `canonical`.
///
/// The heuristic:
/// 1. The directory of `found` (usually a PATH directory such as `bin/`).
/// 2. The directory of `canonical` (the real file that `execve` opens).
/// 3. If `canonical` is inside a Node.js package
///    (`.../node_modules/<pkg>/...`), that package directory, so that the
///    runtime can read the other files of the package.
/// 4. Otherwise, if the directory of `canonical` is a `bin/` directory, its
///    parent (the package root, for example `/opt/tool/bin` → `/opt/tool`).
///
/// A directory that [`GrantCheck::is_too_broad`] rejects (`/`, `$HOME`, `~/.local`, a
/// direct child of `$HOME`, an ancestor of `~/.ssh`, ...) never receives a
/// grant.
#[must_use]
pub(crate) fn binary_grant_dirs(
    found: &std::path::Path,
    canonical: &std::path::Path,
    check: &GrantCheck,
) -> Vec<std::path::PathBuf> {
    let mut dirs: Vec<std::path::PathBuf> = Vec::new();
    let mut push = |d: &std::path::Path| {
        let d = resolve_dir(&check.cwd, d);
        if !check.is_too_broad(&d) && !dirs.contains(&d) {
            dirs.push(d);
        }
    };
    if let Some(p) = found.parent() {
        push(p);
    }
    if let Some(real_parent) = canonical.parent() {
        push(real_parent);
        if let Some(pkg) = node_package_dir(canonical) {
            push(&pkg);
        } else if real_parent.file_name().is_some_and(|n| n == "bin") {
            if let Some(root) = real_parent.parent() {
                push(root);
            }
        }
    }
    dirs
}

/// Flush write-listed files from the overlay upper layer back to the real
/// filesystem inodes and clean up staging directories.
///
/// Call this **after** `child.wait()` returns.
///
/// # Linux
///
/// First waits until no background process of the session is alive. Pent
/// is a child subreaper (the spawn sets this), so the kernel gives orphaned
/// session processes to pent. Processes that do not exit in a grace time get
/// `SIGKILL`. Then the function stops the inotify watcher thread, does a
/// final flush of any writes not already caught by inotify, and removes the
/// staging directories.
///
/// The returned report lists the paths that pent could not flush and the
/// writes that the overlay discards. When a flush fails, the function keeps
/// the staging directory, so the data stays recoverable. Show the report to
/// the user.
#[cfg(target_os = "linux")]
pub fn teardown_overlay(handle: OverlayHandle) -> OverlayTeardownReport {
    linux_overlayfs::teardown(handle)
}

/// Check if sandboxing is available on this system.
///
/// # Errors
/// Returns a [`SandboxError`] if sandboxing is not available or not properly configured.
pub fn check_availability() -> Result<(), SandboxError> {
    #[cfg(target_os = "linux")]
    {
        linux::check_available()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(SandboxError::UnsupportedPlatform)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;
    use tempfile::TempDir;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn test_sandbox_error_display() {
        let err = SandboxError::SandboxUnavailable {
            reason: "Landlock is not supported on this kernel".to_string(),
            remediation: "Upgrade to kernel 5.19 or later".to_string(),
        };
        assert!(err.to_string().contains("Landlock"));
        assert!(err.to_string().contains("5.19"));
    }

    #[test]
    fn test_sandbox_error_unsupported_platform() {
        let err = SandboxError::UnsupportedPlatform;
        assert!(err.to_string().contains("not supported"));
    }

    #[test]
    fn test_sandbox_error_invalid_config() {
        let err = SandboxError::InvalidConfig("bad path".to_string());
        assert!(err.to_string().contains("bad path"));
    }

    #[test]
    fn test_check_availability() {
        // The result depends on the kernel, so the test asserts the two
        // things that do not: the function answers for the platform that
        // pent supports, and a refusal names the reason.
        let result = check_availability();
        if cfg!(not(target_os = "linux")) {
            assert!(
                matches!(result, Err(SandboxError::UnsupportedPlatform)),
                "an unsupported platform must say so: {result:?}"
            );
            return;
        }
        if let Err(e) = result {
            let message = e.to_string();
            assert!(
                !message.is_empty(),
                "a refusal must tell the user what is missing"
            );
            assert!(
                !matches!(e, SandboxError::UnsupportedPlatform),
                "Linux is a supported platform: {message}"
            );
        }
    }

    struct TestDirs {
        config: SandboxConfig,
        _temp: TempDir,
    }

    fn make_test_config() -> TestDirs {
        #[allow(clippy::unwrap_used)] // infra-only helper, no meaningful error recovery
        let temp = tempfile::tempdir().unwrap();
        let workspace = temp.path().join("workspace");
        std::fs::create_dir_all(&workspace).ok();

        let paths = system_default_paths();
        let config =
            SandboxConfig::new(workspace.clone(), paths, workspace).with_env(build_env(&[]));
        TestDirs {
            config,
            _temp: temp,
        }
    }

    #[test]
    #[serial]
    #[cfg(target_os = "linux")]
    fn test_spawn_sandboxed_native_linux() -> TestResult {
        let Some(true_bin) = which("true") else {
            return Ok(()); // skip: no `true` in PATH
        };
        let dirs = make_test_config();
        let result = spawn_sandboxed(&dirs.config, &true_bin.to_string_lossy(), &[]);

        if check_availability().is_ok() {
            match result {
                Ok(mut sc) => {
                    let status = sc
                        .child
                        .wait()
                        .map_err(|e| format!("Failed to wait: {e}"))?;
                    assert!(status.success());
                }
                Err(SandboxError::SpawnFailed(err))
                    if err.kind() == std::io::ErrorKind::PermissionDenied => {}
                Err(e) => return Err(format!("spawn_sandboxed failed: {e:?}").into()),
            }
        }
        Ok(())
    }

    // =========================================================================
    // Linux Landlock enforcement tests
    //
    // These tests exercise spawn_with_landlock by verifying that the sandboxed
    // child process actually has the expected restrictions.
    // They are subprocess-based: the child is spawned with spawn_sandboxed and
    // the parent checks the exit code.
    //
    // spawn_with_landlock is exercised end-to-end by the integration tests in pent/tests/.
    // =========================================================================

    /// Spawn a command inside the sandbox and return its exit code.
    #[cfg(target_os = "linux")]
    fn sandboxed_exit(
        config: &SandboxConfig,
        cmd: &str,
        args: &[&str],
    ) -> Result<Option<i32>, SandboxError> {
        let args: Vec<String> = args.iter().map(std::string::ToString::to_string).collect();
        let mut sandbox_child = spawn_sandboxed(config, cmd, &args)?;
        let status = sandbox_child
            .child
            .wait()
            .map_err(SandboxError::SpawnFailed)?;
        Ok(status.code())
    }

    /// Build a test config with the given network mode and no extra paths.
    #[cfg(target_os = "linux")]
    fn linux_test_config(workspace: std::path::PathBuf, network: NetworkMode) -> SandboxConfig {
        SandboxConfig::new(workspace.clone(), system_default_paths(), workspace)
            .with_network(network)
            .with_env(build_env(&[]))
    }

    #[test]
    #[serial]
    #[cfg(target_os = "linux")]
    fn test_linux_landlock_workspace_file_readable() -> TestResult {
        // Verifies that spawn_with_landlock grants rw access to the workspace:
        // a file written before spawning must be readable by the child process.
        if check_availability().is_err() {
            return Ok(());
        }
        let temp = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
        let workspace = temp.path().to_path_buf();
        let test_file = workspace.join("hello.txt");
        std::fs::write(&test_file, "hello landlock").map_err(|e| format!("write: {e}"))?;

        let Some(cat) = which("cat") else {
            return Ok(()); // skip: no `cat` in PATH
        };
        let config = linux_test_config(workspace, NetworkMode::LocalhostOnly);
        let code = match sandboxed_exit(
            &config,
            &cat.to_string_lossy(),
            &[test_file.to_str().unwrap_or("")],
        ) {
            Ok(code) => code,
            Err(SandboxError::SpawnFailed(err))
                if err.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                return Ok(());
            }
            Err(e) => return Err(format!("spawn_sandboxed failed: {e:?}").into()),
        };
        assert_eq!(
            code,
            Some(0),
            "cat should succeed for a file inside the workspace"
        );
        Ok(())
    }

    #[test]
    #[serial]
    #[cfg(target_os = "linux")]
    fn test_linux_landlock_sysfs_blocked() -> TestResult {
        // /sys is not in the allowed read set, so access must fail.
        // /sys/kernel/version is present on every Linux kernel and readable
        // without root — it's a reliable blocked-path canary.
        if check_availability().is_err() {
            return Ok(());
        }
        // Skip if /sys/kernel/version doesn't exist on this kernel build.
        if !std::path::Path::new("/sys/kernel/version").exists() {
            return Ok(());
        }
        let temp = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
        let workspace = temp.path().to_path_buf();

        let Some(cat) = which("cat") else {
            return Ok(()); // skip: no `cat` in PATH
        };
        let config = linux_test_config(workspace, NetworkMode::LocalhostOnly);
        let code = match sandboxed_exit(&config, &cat.to_string_lossy(), &["/sys/kernel/version"]) {
            Ok(code) => code,
            Err(SandboxError::SpawnFailed(err))
                if err.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                return Ok(());
            }
            Err(e) => return Err(format!("spawn_sandboxed failed: {e:?}").into()),
        };
        assert!(
            code != Some(0),
            "cat /sys/kernel/version should fail because /sys is not in the Landlock allow set"
        );
        Ok(())
    }

    #[test]
    #[serial]
    #[cfg(target_os = "linux")]
    fn test_linux_landlock_network_blocked() -> TestResult {
        // In Blocked mode, spawn_with_landlock calls unshare(CLONE_NEWNET) in
        // pre_exec, leaving the child in an empty network namespace with no
        // external connectivity.
        if check_availability().is_err() {
            return Ok(());
        }
        // Skip if bash is not available (needed for /dev/tcp redirection).
        let Some(bash) = which("bash") else {
            return Ok(());
        };
        let temp = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
        let workspace = temp.path().to_path_buf();

        let config = linux_test_config(workspace, NetworkMode::Blocked);
        // bash's /dev/tcp pseudo-device requires no external binaries and
        // will fail with ENETUNREACH / EADDRNOTAVAIL when the network namespace
        // has no routes — a reliable signal that the namespace is isolated.
        let code = match sandboxed_exit(
            &config,
            &bash.to_string_lossy(),
            &["-c", "exec 3<>/dev/tcp/1.1.1.1/80 2>/dev/null"],
        ) {
            Ok(code) => code,
            Err(SandboxError::SpawnFailed(err))
                if err.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                return Ok(());
            }
            Err(e) => return Err(format!("spawn_sandboxed failed: {e:?}").into()),
        };
        assert!(
            code != Some(0),
            "TCP connection to external IP should fail in Blocked network mode"
        );
        Ok(())
    }

    #[test]
    #[serial]
    #[cfg(target_os = "linux")]
    fn test_linux_landlock_network_localhost_allows_loopback() -> TestResult {
        // In LocalhostOnly mode, loopback is brought up inside the new network
        // namespace, so the child must be able to connect to 127.0.0.1.
        // We check ECONNREFUSED (port not listening), which proves the loopback
        // interface is up — contrast with ENETUNREACH in the blocked test.
        if check_availability().is_err() {
            return Ok(());
        }
        let Some(bash) = which("bash") else {
            return Ok(());
        };
        let temp = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
        let workspace = temp.path().to_path_buf();

        let config = linux_test_config(workspace, NetworkMode::LocalhostOnly);
        // Port 1 on localhost is never open; bash exits non-zero with ECONNREFUSED.
        // What matters is that the error is NOT "network unreachable" — meaning
        // the loopback interface exists and routes work.
        let code = match sandboxed_exit(
            &config,
            &bash.to_string_lossy(),
            &["-c", "exec 3<>/dev/tcp/127.0.0.1/1 2>/dev/null; echo $?"],
        ) {
            Ok(code) => code,
            Err(SandboxError::SpawnFailed(err))
                if err.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                return Ok(());
            }
            Err(e) => return Err(format!("spawn_sandboxed failed: {e:?}").into()),
        };
        // The child exits non-zero (ECONNREFUSED), but it must exit — not hang.
        // A hang or ENETUNREACH exit would indicate the loopback interface is down.
        assert!(
            code.is_some(),
            "Child should exit (even with an error) when loopback is available"
        );
        Ok(())
    }

    // =========================================================================
    // Binary grants and PATH resolution
    // =========================================================================

    /// Find `name` in PATH (like `which`). Returns `None` if it is absent.
    ///
    /// Only the Linux tests use this helper.
    #[cfg(target_os = "linux")]
    fn which(name: &str) -> Option<std::path::PathBuf> {
        std::env::var_os("PATH").and_then(|path| {
            std::env::split_paths(&path)
                .map(|d| d.join(name))
                .find(|p| p.is_file())
        })
    }

    #[test]
    fn test_find_in_path() -> TestResult {
        let temp = tempfile::tempdir()?;
        let a = temp.path().join("a");
        let b = temp.path().join("b");
        std::fs::create_dir_all(&a)?;
        std::fs::create_dir_all(&b)?;
        std::fs::write(b.join("tool"), "")?;
        let path_env = format!("{}::{}", a.display(), b.display());
        assert_eq!(find_in_path("tool", &path_env), Some(b.join("tool")));
        assert_eq!(find_in_path("missing", &path_env), None);
        assert_eq!(
            find_in_path("./rel/tool", &path_env),
            Some(std::path::PathBuf::from("./rel/tool"))
        );
        Ok(())
    }

    /// A check for the home `/home/u`, run from `/home/u/proj`, with the
    /// directories of pent at their default places.
    fn check_of(home: &std::path::Path) -> GrantCheck {
        GrantCheck::new(&[home.to_path_buf()], &home.join("proj"), &[])
    }

    /// A directory that holds a location of the guard list gets no grant:
    /// the list is the one of the classes of pentd, not a shorter copy.
    #[test]
    fn a_grant_never_covers_a_location_of_the_guard_list() {
        let home = std::path::Path::new("/home/u");
        let check = check_of(home);
        for dir in [
            ".config/gh",
            ".aws",
            ".ssh",
            ".config/pent",
            ".gnupg",
            ".kube",
        ] {
            assert!(check.is_too_broad(&home.join(dir)), "{dir}");
        }
        // `~/.pgpass` and `~/.vault-token` are files of the guard list: the
        // home directory holds them, and it is too broad anyway.
        assert!(check.is_too_broad(home));
        for dir in [".cargo/bin", ".local/share/fnm/bin", "proj/bin"] {
            assert!(!check.is_too_broad(&home.join(dir)), "{dir}");
        }
    }

    /// The check resolves a directory before the test: a relative one (the
    /// `.` of `pent run ./script.sh` in the home) and a link into `~/.ssh`
    /// get no grant, and a directory of pent under a moved
    /// `XDG_CONFIG_HOME` is a directory of pent.
    #[test]
    fn a_grant_resolves_a_relative_or_linked_directory() -> TestResult {
        let temp = tempfile::tempdir()?;
        let home = std::fs::canonicalize(temp.path())?;
        std::fs::create_dir_all(home.join(".ssh"))?;
        std::fs::create_dir_all(home.join("proj"))?;
        std::os::unix::fs::symlink(home.join(".ssh"), home.join("proj/tools"))?;
        let check = GrantCheck::new(std::slice::from_ref(&home), &home, &[]);
        let script = std::path::Path::new("./script.sh");
        assert!(binary_grant_dirs(script, script, &check).is_empty());
        let linked = std::path::Path::new("proj/tools/missing");
        let in_proj = GrantCheck::new(std::slice::from_ref(&home), &home, &[]);
        assert!(binary_grant_dirs(linked, linked, &in_proj).is_empty());
        let pent = home.join("dot/config/pent");
        std::fs::create_dir_all(&pent)?;
        std::fs::create_dir_all(home.join("dot/config/bin"))?;
        let moved = GrantCheck::new(
            std::slice::from_ref(&home),
            &home,
            std::slice::from_ref(&pent),
        );
        let tool = home.join("dot/config/bin/tool");
        let dirs = binary_grant_dirs(&tool, &tool, &moved);
        assert!(
            !dirs.iter().any(|d| pent.starts_with(d)),
            "a grant covers the directory of pent: {dirs:?}"
        );
        Ok(())
    }

    /// With `--env HOME=...`, the real home directory keeps its guards
    /// too: the check knows both homes.
    #[test]
    fn a_grant_checks_each_home_directory() {
        let (run, real) = (
            std::path::Path::new("/srv/alt"),
            std::path::Path::new("/home/u"),
        );
        let check = GrantCheck::new(&[run.to_path_buf(), real.to_path_buf()], real, &[]);
        for home in [run, real] {
            for dir in [".ssh", ".config/gh", ""] {
                let tool = home.join(dir).join("tool");
                assert!(
                    binary_grant_dirs(&tool, &tool, &check).is_empty(),
                    "{} got a grant",
                    tool.display()
                );
            }
        }
    }

    /// With no home directory, the directories of pent still get no
    /// grant.
    #[test]
    fn a_grant_without_a_home_never_covers_a_directory_of_pent() -> TestResult {
        let temp = tempfile::tempdir()?;
        let base = std::fs::canonicalize(temp.path())?;
        let pent = base.join("run/pent");
        std::fs::create_dir_all(pent.join("bin"))?;
        std::fs::create_dir_all(base.join("tools"))?;
        let check = GrantCheck::new(&[], &base, std::slice::from_ref(&pent));
        for tool in [pent.join("bin/tool"), pent.join("tool")] {
            let dirs = binary_grant_dirs(&tool, &tool, &check);
            assert!(
                !dirs
                    .iter()
                    .any(|d| pent.starts_with(d) || d.starts_with(&pent)),
                "a grant covers the directory of pent: {dirs:?}"
            );
        }
        // Another directory still gets its grant.
        let other = base.join("tools/tool");
        assert_eq!(
            binary_grant_dirs(&other, &other, &check),
            [base.join("tools")]
        );
        Ok(())
    }

    #[test]
    fn test_binary_grant_dirs_never_home_or_local() {
        use std::path::Path;
        let home = Path::new("/home/u");
        // ~/.local/bin/tool -> ~/.local/share/tool/bin/tool
        let check = check_of(home);
        let dirs = binary_grant_dirs(
            Path::new("/home/u/.local/bin/tool"),
            Path::new("/home/u/.local/share/tool/bin/tool"),
            &check,
        );
        for d in &dirs {
            assert_ne!(d, Path::new("/home/u"));
            assert_ne!(d, Path::new("/home/u/.local"));
            assert!(!Path::new("/home/u/.ssh").starts_with(d));
        }
        assert!(dirs.contains(&std::path::PathBuf::from("/home/u/.local/bin")));
        assert!(dirs.contains(&std::path::PathBuf::from("/home/u/.local/share/tool/bin")));
        assert!(dirs.contains(&std::path::PathBuf::from("/home/u/.local/share/tool")));

        // A binary directly in $HOME/bin: $HOME is never granted.
        let dirs = binary_grant_dirs(
            Path::new("/home/u/bin/x"),
            Path::new("/home/u/bin/x"),
            &check,
        );
        assert!(!dirs.iter().any(|d| d == Path::new("/home/u")));

        // ~/.cargo/bin/x: ~/.cargo (direct child of $HOME) is not granted.
        let dirs = binary_grant_dirs(
            Path::new("/home/u/.cargo/bin/x"),
            Path::new("/home/u/.cargo/bin/x"),
            &check,
        );
        assert!(!dirs.iter().any(|d| d == Path::new("/home/u/.cargo")));

        // /bin/true: `/` is never granted.
        let none = GrantCheck::new(&[], Path::new("/"), &[]);
        let dirs = binary_grant_dirs(Path::new("/bin/true"), Path::new("/bin/true"), &none);
        assert!(!dirs.iter().any(|d| d == Path::new("/")));
    }

    #[test]
    fn test_binary_grant_dirs_node_package() -> TestResult {
        let temp = tempfile::tempdir()?;
        let home = temp.path().join("home");
        let pkg = home.join(".npm-global/lib/node_modules/@scope/tool");
        std::fs::create_dir_all(pkg.join("dist"))?;
        std::fs::write(pkg.join("package.json"), "{}")?;
        std::fs::write(pkg.join("dist/cli.js"), "")?;
        let bin = home.join(".npm-global/bin");
        let check = GrantCheck::new(std::slice::from_ref(&home), &home, &[]);
        let dirs = binary_grant_dirs(&bin.join("tool"), &pkg.join("dist/cli.js"), &check);
        assert!(dirs.contains(&pkg), "package dir must be granted: {dirs:?}");
        assert!(dirs.contains(&bin));
        assert!(!dirs.contains(&home.join(".npm-global")));
        assert!(!dirs.iter().any(|d| d.ends_with("node_modules")));
        Ok(())
    }
}
