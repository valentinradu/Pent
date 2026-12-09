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
mod linux_watch;

#[cfg(target_os = "linux")]
mod linux_unixconn;

#[cfg(target_os = "linux")]
mod linux_loopback;

#[cfg(target_os = "linux")]
mod linux_fuse;

#[cfg(target_os = "linux")]
mod linux_graft;

#[cfg(target_os = "linux")]
mod linux_procfacts;

pub use config::{system_default_paths, AccessDecider, FuseAreas, SandboxConfig};
pub use env::{build_env, resolve_path_directories, resolve_path_dirs_from};
#[cfg(target_os = "linux")]
pub use linux::check_user_namespaces;
#[cfg(target_os = "linux")]
pub use linux_procfacts::Caller;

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
pub use linux::{proc_isolation, request_end, ProcDenial, ProcIsolation};
#[cfg(target_os = "linux")]
pub use linux_proxynet::{child_proxy_addr, ProxyListeners, CHILD_DNS_PORT, CHILD_PROXY_PORT};
pub use pent_settings::{Mount, NetworkMode, SandboxPaths, SandboxSettings};

use std::process::Child;
use thiserror::Error;

/// A sandboxed child process.
pub struct SandboxChild {
    /// The child process handle.
    pub child: Child,
    /// The proxy listeners for `ProxyOnly` mode on Linux. The child made
    /// them in its network namespace before `exec`. Give them to the proxy;
    /// the child can reach nothing else.
    #[cfg(target_os = "linux")]
    pub proxy_listeners: Option<ProxyListeners>,
    /// The events of the run: each decision of the FUSE server, and each
    /// connection to a Unix socket or to a port on localhost that the
    /// supervisor decides. The channel closes only after the caller reaps
    /// the last process of the tree.
    pub events: Option<std::sync::mpsc::Receiver<pent_rules::WatchEvent>>,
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
/// On Linux, the child gets `PR_SET_PDEATHSIG(SIGKILL)`: it dies when pent
/// dies. The stub of a session with no PID namespace gets `SIGTERM` in
/// its place: it kills the command and ends the orphans before it exits. The kernel sends this signal when the *thread* that called `fork`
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
            // The same list as the pent class of pentd.
            let pent_dirs = pent_settings::PentDirs::all_from_env();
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
        let spawned = linux::spawn_linux(config, cmd, args, &config.env, &path_dirs)?;
        Ok(SandboxChild {
            child: spawned.child,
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
    classes: Vec<pent_rules::Classifier>,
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
            .map(|h| pent_rules::Classifier::new(h, &dirs))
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
                || classes.subtree_holds_guard_for(dir, pent_rules::FileKind::Exec)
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
mod tests;
