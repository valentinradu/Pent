//! The paths of a sandbox ([`SandboxPaths`]) and the expansion of `~` and of
//! a relative path. The functions read nothing from the file system.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;

/// A `read_write` entry uses a glob, which the Linux backend does not support.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[error(
    "read_write path {entry:?} uses a glob ('*') which is not supported \
     on Linux (a Landlock rule binds to one existing path); \
     remove the trailing '*' or use the exact filename"
)]
pub struct RwGlobError {
    /// The `read_write` entry that ends with `*`.
    pub entry: String,
}

type ExpandedPath = (PathBuf, bool);
type ExpandedPathLists = (
    Vec<ExpandedPath>,
    Vec<ExpandedPath>,
    Vec<ExpandedPath>,
    Vec<ExpandedPath>,
);

/// Filesystem paths made available to the sandboxed process.
///
/// Each entry is a string. Pent expands a leading `~` or `~/` to the home
/// directory. Pent does not expand environment variables such as `$HOME`.
/// [`SandboxPaths::resolve_relative`] resolves a relative entry against the
/// workspace.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxPaths {
    /// Paths that may be traversed (stat / readdir) but not read or written.
    #[serde(default)]
    pub traversal: Vec<String>,
    /// Paths accessible for reading.
    #[serde(default)]
    pub read: Vec<String>,
    /// Paths accessible for reading and execution (binary directories, installed tools).
    #[serde(default)]
    pub execute: Vec<String>,
    /// Paths accessible for reading and writing.
    #[serde(default)]
    pub read_write: Vec<String>,
}

impl SandboxPaths {
    /// Merge `other` paths on top of `self`, deduplicating all four lists.
    #[must_use]
    pub fn merge(mut self, other: Self) -> Self {
        self.traversal.extend(other.traversal);
        dedup_preserve_order(&mut self.traversal);
        self.read.extend(other.read);
        dedup_preserve_order(&mut self.read);
        self.execute.extend(other.execute);
        dedup_preserve_order(&mut self.execute);
        self.read_write.extend(other.read_write);
        dedup_preserve_order(&mut self.read_write);
        self
    }

    /// Validate that no `read_write` entry ends with `*`.
    ///
    /// On Linux, a Landlock rule binds to the inode of one existing path, so
    /// a glob pattern (`~/.claude.json*`) cannot name the files that a
    /// program makes later. A file in a FUSE area needs no such rule: the
    /// FUSE server decides each access by its path.
    ///
    /// # Errors
    ///
    /// Returns [`RwGlobError`] for the first `read_write` entry that ends
    /// with `*`.
    pub fn validate_no_rw_globs(&self) -> Result<(), RwGlobError> {
        match self.read_write.iter().find(|entry| entry.ends_with('*')) {
            Some(entry) => Err(RwGlobError {
                entry: entry.clone(),
            }),
            None => Ok(()),
        }
    }

    /// Resolve each relative entry against `base`.
    ///
    /// An entry that starts with `/` or `~` does not change. Pent does not
    /// normalize `..`, thus an entry such as `../other` names a directory
    /// outside `base`.
    pub fn resolve_relative(&mut self, base: &Path) {
        for list in [
            &mut self.traversal,
            &mut self.read,
            &mut self.execute,
            &mut self.read_write,
        ] {
            for entry in list.iter_mut() {
                if let Some(resolved) = resolve_entry(entry, base) {
                    *entry = resolved;
                }
            }
        }
    }

    /// Expand each list into `PathBuf` values.
    ///
    /// Expand paths, resolving `~/` to the user's home directory.
    ///
    /// Returns `(traversal, read, execute, read_write)` where each list contains
    /// `(path, is_glob)` pairs.  A path is a glob when the config entry ends
    /// with `*`; the `*` is stripped from the returned `PathBuf` and callers
    /// should treat the path as a prefix (matching the path and everything
    /// under / starting with it).
    #[must_use]
    pub fn expand_paths(&self) -> ExpandedPathLists {
        let home = dirs::home_dir();
        let expand = |s: &str| -> ExpandedPath {
            let (s, is_glob) = s
                .strip_suffix('*')
                .map_or((s, false), |stripped| (stripped, true));
            (expand_tilde(Path::new(s), home.as_deref()), is_glob)
        };
        let to_paths = |v: &Vec<String>| v.iter().map(|s| expand(s)).collect::<Vec<_>>();
        (
            to_paths(&self.traversal),
            to_paths(&self.read),
            to_paths(&self.execute),
            to_paths(&self.read_write),
        )
    }
}

/// Expand a leading `~` component in `path` to the home directory of the
/// user.
///
/// The path does not change when the home directory is not known or when the
/// first component is not `~`. Use this function for a list that
/// [`SandboxPaths`] does not hold, for example the Unix sockets of a
/// profile.
#[must_use]
pub(crate) fn expand_home(path: &Path) -> PathBuf {
    expand_tilde(path, dirs::home_dir().as_deref())
}

/// Expand a leading `~` component in `path` to the home directory of the
/// user, then make a relative result absolute against `base`.
///
/// An absolute path stays as it is, and an empty path gives `base`. Only
/// the component `~` expands: `~user` is a relative name. When the home
/// directory is not known, `~` stays and the path joins `base`. The
/// function does not remove `..` and reads nothing from the file system.
#[must_use]
pub fn expand_and_join(path: &Path, base: &Path) -> PathBuf {
    expand_and_join_with(path, dirs::home_dir().as_deref(), base)
}

/// [`expand_and_join`] with the home directory `home`.
pub(crate) fn expand_and_join_with(path: &Path, home: Option<&Path>, base: &Path) -> PathBuf {
    let expanded = expand_tilde(path, home);
    if expanded.as_os_str().is_empty() {
        // `Path::join` with an empty path adds a separator at the end.
        return base.to_path_buf();
    }
    base.join(expanded)
}

/// The home directory of the child of a run.
///
/// `run_home` is the `HOME` of the environment of the run (from `--env` or
/// from the environment of pent). It wins when it is set; else the home
/// directory of the user applies. A relative `HOME` of the run names a
/// directory below `cwd`, the working directory of the child, as it does
/// for the programs of the child. An empty `HOME` of the run, or a home
/// directory of the user that is not absolute, gives `None`. The function
/// reads nothing from the file system.
///
/// The FUSE area, the classes of pentd and the agent sockets of the mask
/// all use this function, so they agree on one directory.
#[must_use]
pub fn child_home(run_home: Option<&str>, cwd: &Path) -> Option<PathBuf> {
    child_home_with(run_home, dirs::home_dir(), cwd)
}

/// [`child_home`] with the home directory of the user `user_home`.
fn child_home_with(
    run_home: Option<&str>,
    user_home: Option<PathBuf>,
    cwd: &Path,
) -> Option<PathBuf> {
    match run_home {
        Some("") => None,
        Some(home) => Some(cwd.join(home)),
        None => user_home.filter(|home| home.is_absolute()),
    }
}

/// Expand a leading `~` component in `path` to `home`.
///
/// The path does not change when `home` is `None` or when the first component
/// is not `~`.
pub(crate) fn expand_tilde(path: &Path, home: Option<&Path>) -> PathBuf {
    let Some(home) = home else {
        return path.to_path_buf();
    };
    match path.strip_prefix("~") {
        Ok(rest) if rest.as_os_str().is_empty() => home.to_path_buf(),
        Ok(rest) => home.join(rest),
        Err(_) => path.to_path_buf(),
    }
}

/// Resolve one relative config entry against `base`.
///
/// Returns `None` when the entry is empty, absolute, or starts with `~`, or
/// when the result is not valid UTF-8. In these cases the entry stays as it is.
fn resolve_entry(entry: &str, base: &Path) -> Option<String> {
    if entry.is_empty() || entry.starts_with('~') || Path::new(entry).is_absolute() {
        return None;
    }
    base.join(entry).into_os_string().into_string().ok()
}

/// Remove duplicates from a `Vec<String>` while preserving insertion order.
fn dedup_preserve_order(v: &mut Vec<String>) {
    let mut seen = std::collections::HashSet::new();
    v.retain(|x| seen.insert(x.clone()));
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test stops at the first failure
mod tests;
