//! The git directory of the working directory and of the workspace
//! (SEC-5 in `docs/audit/security-10.1.md`).
//!
//! `git` on the host reads the config of a repository and runs its hooks.
//! `core.fsmonitor`, `core.hooksPath`, an alias or a hook in
//! `.git/hooks` runs a command with all the rights of the user, at the next
//! `git` command of the user, outside the sandbox. `-w` gives the program
//! the whole workspace, so pent protects these paths with mounts, as it
//! protects `<workspace>/.pent`:
//!
//! - **The pins.** The git directory (and the common directory of a
//!   worktree) is bound onto itself. A mount point cannot be renamed or
//!   removed (`EBUSY`), so the program cannot put a new git directory in
//!   its place. The program still writes in it: `git add` and `git commit`
//!   write the objects, the refs and the index.
//! - **The read-only paths.** `config`, `hooks` and `config.worktree` of
//!   the repository, and for a worktree the `.git` file and the
//!   `commondir` file, which name the git directory. Each one is a
//!   read-only bind onto itself.
//!
//! A repository with a `HEAD` and no `hooks` or no `config` gets an empty
//! one before the mounts, as `git init` makes them: a mount needs a path,
//! and else the program could make the missing path.
//!
//! The limits: a `.git` that is a link can be replaced (a mount point
//! cannot be a link); a missing `commondir` can be made in the git
//! directory of a main repository; the config and the hooks of a submodule
//! (`.git/modules`) stay writable; a repository that the program makes
//! during the run has no protection. See `docs/security/linux-sandbox.md`.

use std::path::{Path, PathBuf};

/// The most bytes of a `.git` file or of a `commondir` file that pent
/// reads. A real one holds one path.
const MAX_POINTER: u64 = 4096;

/// The mounts that protect the git directories of a sandbox.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct GitGuard {
    /// The directories to bind onto themselves, so that no rename and no
    /// removal replaces them.
    pub(crate) pins: Vec<PathBuf>,
    /// The paths to bind read-only onto themselves.
    pub(crate) readonly: Vec<PathBuf>,
}

impl GitGuard {
    /// The guard of the nearest repository of each directory of `dirs`:
    /// the directory itself or its nearest parent with a `.git`. Each path
    /// exists. A repository with a `HEAD` gets an empty `hooks` and `config`
    /// when they are missing.
    pub(crate) fn of(dirs: &[&Path]) -> Self {
        let mut guard = Self::default();
        for dir in dirs {
            if let Some(dot_git) = nearest_dot_git(dir) {
                guard.add_repository(&dot_git);
            }
        }
        guard
    }

    /// Add the paths of the repository whose `.git` is `dot_git`.
    fn add_repository(&mut self, dot_git: &Path) {
        let Ok(meta) = std::fs::symlink_metadata(dot_git) else {
            return;
        };
        let git_dir = if meta.is_file() {
            // A worktree or a submodule: the file names the git directory.
            let Some(target) = read_pointer(dot_git, "gitdir:") else {
                return;
            };
            let base = dot_git.parent().unwrap_or(dot_git);
            self.push_readonly(dot_git.to_path_buf());
            base.join(target)
        } else {
            dot_git.to_path_buf()
        };
        let Ok(git_dir) = std::fs::canonicalize(&git_dir) else {
            return;
        };
        if !git_dir.is_dir() {
            return;
        }
        let commondir = git_dir.join("commondir");
        let common = match read_pointer(&commondir, "") {
            Some(rel) => {
                self.push_readonly(commondir);
                match std::fs::canonicalize(git_dir.join(rel)) {
                    Ok(common) if common.is_dir() => common,
                    _ => git_dir.clone(),
                }
            }
            None => git_dir.clone(),
        };
        make_missing(&common);
        for dir in [&git_dir, &common] {
            if !self.pins.contains(dir) {
                self.pins.push(dir.clone());
            }
        }
        for path in [
            common.join("config"),
            common.join("hooks"),
            common.join("config.worktree"),
            git_dir.join("config.worktree"),
        ] {
            if std::fs::symlink_metadata(&path).is_ok() {
                self.push_readonly(path);
            }
        }
    }

    /// Add `path` to the read-only paths, one time.
    fn push_readonly(&mut self, path: PathBuf) {
        if !self.readonly.contains(&path) {
            self.readonly.push(path);
        }
    }
}

/// The `.git` of `dir` or of its nearest parent, or `None`.
fn nearest_dot_git(dir: &Path) -> Option<PathBuf> {
    dir.ancestors()
        .map(|a| a.join(".git"))
        .find(|p| std::fs::symlink_metadata(p).is_ok())
}

/// The path in the small file `file` after `prefix` (`gitdir: PATH`, or
/// only `PATH` for `commondir`), or `None`.
fn read_pointer(file: &Path, prefix: &str) -> Option<PathBuf> {
    use std::io::Read as _;
    let meta = std::fs::symlink_metadata(file).ok()?;
    if !meta.is_file() || meta.len() > MAX_POINTER {
        return None;
    }
    let mut text = String::new();
    std::fs::File::open(file)
        .ok()?
        .take(MAX_POINTER)
        .read_to_string(&mut text)
        .ok()?;
    let line = text.lines().next()?.strip_prefix(prefix)?.trim();
    (!line.is_empty()).then(|| PathBuf::from(line))
}

/// Make an empty `hooks` directory and an empty `config` file in the
/// common directory `common` when they are missing and `common` has a
/// `HEAD`, as `git init` makes them. A failure leaves the path missing.
fn make_missing(common: &Path) {
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    if std::fs::symlink_metadata(common.join("HEAD")).is_err() {
        return;
    }
    let hooks = common.join("hooks");
    if std::fs::symlink_metadata(&hooks).is_err() {
        if let Err(e) = std::fs::DirBuilder::new().mode(0o755).create(&hooks) {
            tracing::debug!("no hooks directory in {}: {e}", common.display());
        }
    }
    let config = common.join("config");
    if std::fs::symlink_metadata(&config).is_err() {
        let made = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&config);
        if let Err(e) = made {
            tracing::debug!("no config file in {}: {e}", common.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// A main repository: the git directory is pinned, and its config and
    /// hooks are read-only, also from a directory below the root. A
    /// missing `hooks` and `config` are made first.
    #[test]
    fn a_repository_pins_its_git_directory_and_keeps_config_and_hooks() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let root = std::fs::canonicalize(tmp.path())?;
        let git = root.join("ws/.git");
        std::fs::create_dir_all(&git)?;
        std::fs::create_dir_all(root.join("ws/src"))?;
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n")?;
        let guard = GitGuard::of(&[&root.join("ws/src"), &root.join("ws")]);
        assert_eq!(guard.pins, std::slice::from_ref(&git));
        assert_eq!(guard.readonly, [git.join("config"), git.join("hooks")]);
        assert!(git.join("hooks").is_dir() && git.join("config").is_file());
        // No repository: no mounts.
        std::fs::create_dir(root.join("other"))?;
        let none = GitGuard::of(&[&root.join("other")]);
        assert!(!none.pins.iter().any(|p| p.starts_with(&root)), "{none:?}");
        Ok(())
    }

    /// A worktree: its `.git` file and its `commondir` are read-only, and
    /// the config and the hooks of the common directory too, wherever it
    /// is. Both git directories are pinned.
    #[test]
    fn a_worktree_protects_the_common_directory_of_its_repository() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let root = std::fs::canonicalize(tmp.path())?;
        let common = root.join("main/.git");
        let wt_git = common.join("worktrees/wt");
        std::fs::create_dir_all(&wt_git)?;
        std::fs::create_dir_all(common.join("hooks"))?;
        std::fs::write(common.join("HEAD"), "ref: refs/heads/main\n")?;
        std::fs::write(common.join("config"), "[core]\n")?;
        std::fs::write(wt_git.join("commondir"), "../..\n")?;
        std::fs::write(wt_git.join("config.worktree"), "")?;
        std::fs::create_dir(root.join("wt"))?;
        std::fs::write(
            root.join("wt/.git"),
            format!("gitdir: {}\n", wt_git.display()),
        )?;
        let guard = GitGuard::of(&[&root.join("wt")]);
        assert_eq!(guard.pins, [wt_git.clone(), common.clone()]);
        for path in [
            root.join("wt/.git"),
            wt_git.join("commondir"),
            common.join("config"),
            common.join("hooks"),
            wt_git.join("config.worktree"),
        ] {
            assert!(guard.readonly.contains(&path), "{path:?}: {guard:?}");
        }
        // A relative `gitdir` resolves against the directory of the file.
        std::fs::write(root.join("wt/.git"), "gitdir: ../main/.git/worktrees/wt\n")?;
        assert_eq!(GitGuard::of(&[&root.join("wt")]).pins, guard.pins);
        Ok(())
    }

    /// A `.git` file that names no directory, or that is too long, adds
    /// only the file itself, or nothing.
    #[test]
    fn a_bad_git_file_adds_no_directory() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let root = std::fs::canonicalize(tmp.path())?;
        std::fs::create_dir(root.join("a"))?;
        std::fs::write(root.join("a/.git"), "gitdir: /no/such/dir\n")?;
        let guard = GitGuard::of(&[&root.join("a")]);
        assert!(guard.pins.is_empty(), "{guard:?}");
        std::fs::write(root.join("a/.git"), "x".repeat(5000))?;
        assert_eq!(GitGuard::of(&[&root.join("a")]), GitGuard::default());
        Ok(())
    }
}
