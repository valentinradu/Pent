//! The stores of pent: the rule files and the profiles.
//!
//! | Path | Content |
//! |---|---|
//! | `<state>/rules/<key>.toml` | The rules of one key (see `docs/design/pent.md`). |
//! | `<state>/profiles/<name>.toml` | A profile: a named set of rules. |
//! | `<state>/profiles/.uses.toml` | The profiles that each key uses. |
//! | `<config>/policy.toml` | The global policy. Only the user writes it. |
//!
//! `<config>` is `$XDG_CONFIG_HOME/pent` (default `~/.config/pent`) and
//! `<state>` is `$XDG_STATE_HOME/pent` (default `~/.local/state/pent`).
//!
//! Pent writes each file atomically, with the mode `0600`. The directories
//! get the mode `0700` when pent creates them.

mod file;
mod links;
mod pent_dirs;
mod policy;
mod project;
pub mod sign;

pub use links::{LinksError, ProfileLinks};
pub use pent_dirs::PentDirs;
pub use policy::load_global_policy;
pub use project::{load_project_policy, project_dirs, ProjectPolicy};

use std::path::PathBuf;

use pent_rules::{RuleFileError, RuleKey, RulePath, RuleSet, Target};
use thiserror::Error;

use crate::private_file::write_atomic_private;

/// File extension of the rule files.
const RULES_EXTENSION: &str = "toml";
/// The largest rule file that pent reads: about 25,000 rules.
const MAX_RULES_LEN: u64 = 4 * 1024 * 1024;

use file::{create_private_dir, read_dir_optional, read_store_text, remove_optional};
use links::{LINKS_FILE, LINKS_LOCK};

/// Errors from profile store operations.
#[derive(Error, Debug)]
pub enum StoreError {
    /// The location of the store is not known (`$HOME` is not set).
    #[error("Cannot find the pent directories: the home directory is not available")]
    NoHome,

    /// An I/O operation on a file of the store failed.
    #[error("I/O error on {}: {source}", path.display())]
    Io {
        /// The file or directory.
        path: PathBuf,
        /// The I/O error.
        source: std::io::Error,
    },

    /// A file of the store is not valid UTF-8.
    #[error("{} is not valid UTF-8", path.display())]
    NotUtf8 {
        /// The file.
        path: PathBuf,
    },

    /// A rule file is not valid, or pent cannot encode the rules.
    #[error("{}: {source}", path.display())]
    Rules {
        /// The rule file.
        path: PathBuf,
        /// The problem. It is in a box because a TOML error is large.
        source: Box<RuleFileError>,
    },

    /// The file of the links between the keys and the profiles is not
    /// valid, or pent cannot encode it.
    #[error("{}: {source}", path.display())]
    Links {
        /// The file of the links.
        path: PathBuf,
        /// The problem. It is in a box because a TOML error is large.
        source: Box<LinksError>,
    },

    /// A rule file is a symbolic link, a directory or a special file. Pent
    /// does not follow a link: the rules decide what a program can do, so
    /// they must be the file in the store. A FIFO would block the read.
    #[error("{} is not a regular file; pent reads only a regular file here", path.display())]
    NotRegular {
        /// The file.
        path: PathBuf,
    },

    /// A rule file is larger than the limit.
    #[error("{} has more than {max_len} bytes", path.display())]
    TooLarge {
        /// The file.
        path: PathBuf,
        /// The limit in bytes.
        max_len: u64,
    },
}

/// The rule files: one TOML file for each key in `<state>/rules/`.
///
/// pentd is the only writer. A user can read and edit a file. Pent reads it
/// again at each load, and a change keeps the comments of the user (see
/// [`RuleSet::update_toml`]).
#[derive(Debug, Clone)]
pub struct RuleStore {
    dir: PathBuf,
    /// The home directory, for a `~` in a rule file.
    home: Option<PathBuf>,
}

/// The lock on the rule file of one key. See [`RuleStore::update`].
///
/// The lock ends when the value drops, and the kernel ends it when the
/// process ends, also after a crash.
#[derive(Debug)]
struct RulesLock {
    _file: std::fs::File,
}

impl RuleStore {
    /// Open the store at the default location (see [`PentDirs::from_env`]).
    ///
    /// # Errors
    /// Returns `StoreError::NoHome` when the location is not known.
    pub fn open_default() -> Result<Self, StoreError> {
        PentDirs::from_env()
            .map(|dirs| Self::new(&dirs))
            .ok_or(StoreError::NoHome)
    }

    /// Open the store in the given directories.
    #[must_use]
    pub fn new(dirs: &PentDirs) -> Self {
        Self {
            dir: dirs.rules_dir(),
            home: dirs::home_dir(),
        }
    }

    /// Open the store of the profiles in the given directories: one rule
    /// file for each profile, with the name of the profile in the form of
    /// a key, and the file of the links ([`ProfileLinks`]). Only the
    /// commands of the user write it; pentd never does, so pentd stays the
    /// only writer of the rules of each key.
    #[must_use]
    pub fn profiles(dirs: &PentDirs) -> Self {
        Self {
            dir: dirs.profiles_dir(),
            home: dirs::home_dir(),
        }
    }

    /// Open the store of the profiles at the default location.
    ///
    /// # Errors
    /// Returns `StoreError::NoHome` when the location is not known.
    pub fn open_profiles() -> Result<Self, StoreError> {
        PentDirs::from_env()
            .map(|dirs| Self::profiles(&dirs))
            .ok_or(StoreError::NoHome)
    }

    /// The same store, with `home` for a `~` in a rule file. A test sets
    /// it, so the text of a file does not depend on the user.
    #[must_use]
    pub fn with_home(mut self, home: Option<PathBuf>) -> Self {
        self.home = home;
        self
    }

    /// The path of the file of the links. Its name starts with `.`, so it
    /// is never a profile.
    #[must_use]
    pub(crate) fn links_path(&self) -> PathBuf {
        self.dir.join(LINKS_FILE)
    }

    /// Read the links between the keys and the profiles. A missing file
    /// gives no link.
    ///
    /// # Errors
    /// Returns `StoreError::Links` when the file is not valid, and the
    /// errors of a read of a rule file.
    pub fn links(&self) -> Result<ProfileLinks, StoreError> {
        let path = self.links_path();
        let Some(text) = read_store_text(&path)? else {
            return Ok(ProfileLinks::default());
        };
        ProfileLinks::from_toml(&text).map_err(|source| StoreError::Links {
            path,
            source: Box::new(source),
        })
    }

    /// Change the links with `change` under a lock, and write the file
    /// again. Returns the value of `change`.
    ///
    /// # Errors
    /// Returns the errors of [`RuleStore::links`], and `StoreError::Io`
    /// when the lock or the write fails.
    pub fn update_links<R>(
        &self,
        change: impl FnOnce(&mut ProfileLinks) -> R,
    ) -> Result<R, StoreError> {
        let _lock = self.lock_at(self.dir.join(LINKS_LOCK))?;
        let mut links = self.links()?;
        let before = links.clone();
        let result = change(&mut links);
        if links != before {
            let path = self.links_path();
            let text = links.to_toml();
            write_atomic_private(&path, text.as_bytes())
                .map_err(|source| StoreError::Io { path, source })?;
        }
        Ok(result)
    }

    /// The path of the rule file of `key`. A key is always a safe file
    /// name, so the path stays in the directory.
    #[must_use]
    pub fn path(&self, key: &RuleKey) -> PathBuf {
        self.dir.join(format!("{key}.{RULES_EXTENSION}"))
    }

    /// The path of the lock file of `key`. Its name starts with `.`, so it
    /// is never a key.
    fn lock_path(&self, key: &RuleKey) -> PathBuf {
        self.dir.join(format!(".{key}.lock"))
    }

    /// Read the rules of `key`. A missing file gives no rules.
    ///
    /// # Errors
    /// Returns `StoreError::NotRegular` when the path is a symbolic link, a
    /// directory or a special file, `StoreError::TooLarge` when the file is
    /// larger than the limit, `StoreError::Rules` when the file is not
    /// valid, and `StoreError::Io` when the read fails.
    pub fn load(&self, key: &RuleKey) -> Result<RuleSet, StoreError> {
        Ok(self.read(key)?.0)
    }

    /// Read the rules of `key` and the text of the file.
    fn read(&self, key: &RuleKey) -> Result<(RuleSet, Option<String>), StoreError> {
        let path = self.path(key);
        let Some(text) = read_store_text(&path)? else {
            return Ok((RuleSet::new(key.clone()), None));
        };
        let rules =
            RuleSet::from_toml(key.clone(), &text, self.home.as_deref()).map_err(|source| {
                StoreError::Rules {
                    path,
                    source: Box::new(source),
                }
            })?;
        Ok((rules, Some(text)))
    }

    /// Change the rules of `key` with `change`, and write the file again.
    /// Returns the value of `change`.
    ///
    /// The call holds a lock on the key from the read to the write, so two
    /// pent processes cannot lose each other's change. It reads the file
    /// again, so it also sees an edit of the user that came before the
    /// call. The write is atomic, with the mode `0600`, and it keeps the
    /// comments of the user. The rename never follows a symbolic link: a
    /// link that appears at the path after the read is replaced, and its
    /// target does not change.
    ///
    /// # Errors
    /// Returns the errors of [`RuleStore::load`]: pent does not write over a
    /// file that it cannot read. Also returns `StoreError::Rules` when pent
    /// cannot encode the rules, and `StoreError::Io` when the lock or the
    /// write fails.
    pub fn update<R>(
        &self,
        key: &RuleKey,
        change: impl FnOnce(&mut RuleSet) -> R,
    ) -> Result<R, StoreError> {
        let _lock = self.lock(key)?;
        let path = self.path(key);
        let (mut rules, old) = self.read(key)?;
        let result = change(&mut rules);
        // The change cannot move the rules to the file of another key.
        rules.key = key.clone();
        let home = self.home.as_deref();
        let now = std::time::SystemTime::now();
        let text = match &old {
            Some(old) => rules.update_toml(old, home, now),
            None => rules.to_toml(home, now),
        }
        .map_err(|source| StoreError::Rules {
            path: path.clone(),
            source: Box::new(source),
        })?;
        if old.as_deref() != Some(text.as_str()) {
            write_atomic_private(&path, text.as_bytes())
                .map_err(|source| StoreError::Io { path, source })?;
        }
        Ok(result)
    }

    /// Write `rules` in place of the rules of `rules.key`, with
    /// [`RuleStore::update`]. Returns the path of the file. Only the tests
    /// use it, to set up the rules of a key.
    ///
    /// # Errors
    /// Returns the errors of [`RuleStore::update`].
    #[cfg(test)]
    pub(crate) fn save(&self, rules: &RuleSet) -> Result<PathBuf, StoreError> {
        self.update(&rules.key, |set| {
            set.rules.clone_from(&rules.rules);
            set.defaults = rules.defaults;
        })?;
        Ok(self.path(&rules.key))
    }

    /// The keys that have a rule file, in order. Pent skips a file whose
    /// name is not a valid key, and an entry that is not a regular file.
    ///
    /// # Errors
    /// Returns `StoreError::Io` when pent cannot read the directory.
    pub fn keys(&self) -> Result<Vec<RuleKey>, StoreError> {
        let mut keys: Vec<RuleKey> = read_dir_optional(&self.dir)?
            .iter()
            .filter(|p| p.extension().is_some_and(|e| e == RULES_EXTENSION))
            .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
            .filter_map(|p| p.file_stem()?.to_str()?.parse().ok())
            .collect();
        keys.sort();
        Ok(keys)
    }

    /// Remove the rules of `key` that `which` names, under the lock of the
    /// key. Returns how many rules went. When no rule is left, the rule file goes too, so no key stays
    /// with an empty file. A key with no file stays with no file. The lock
    /// file stays: a removal of a lock file that another process holds
    /// would break the lock.
    ///
    /// # Errors
    /// Returns the errors of [`RuleStore::update`].
    pub fn forget(&self, key: &RuleKey, which: ForgetRules<'_>) -> Result<usize, StoreError> {
        let _lock = self.lock(key)?;
        let path = self.path(key);
        let (mut rules, old) = self.read(key)?;
        let Some(old) = old else {
            return Ok(0);
        };
        let before = rules.rules.len();
        match which {
            ForgetRules::Rule { target, workspace } => rules
                .rules
                .retain(|r| r.target != *target || r.workspace.as_ref() != workspace),
            ForgetRules::All => rules.rules.clear(),
        }
        let count = before.saturating_sub(rules.rules.len());
        if count == 0 {
            return Ok(0);
        }
        if rules.rules.is_empty() {
            remove_optional(&path)?;
            return Ok(count);
        }
        let text = rules
            .update_toml(&old, self.home.as_deref(), std::time::SystemTime::now())
            .map_err(|source| StoreError::Rules {
                path: path.clone(),
                source: Box::new(source),
            })?;
        write_atomic_private(&path, text.as_bytes())
            .map_err(|source| StoreError::Io { path, source })?;
        Ok(count)
    }

    /// Remove the rule file of `key`. Returns `true` when the file existed.
    ///
    /// # Errors
    /// Returns `StoreError::Io` when the lock or the removal fails.
    pub fn remove(&self, key: &RuleKey) -> Result<bool, StoreError> {
        let _lock = self.lock(key)?;
        remove_optional(&self.path(key))
    }

    /// Take the lock of `key`. The call waits while another process holds
    /// it.
    fn lock(&self, key: &RuleKey) -> Result<RulesLock, StoreError> {
        self.lock_at(self.lock_path(key))
    }

    /// Take the lock of the lock file `path` in the directory of the
    /// store. The call waits while another process holds it.
    fn lock_at(&self, path: PathBuf) -> Result<RulesLock, StoreError> {
        use std::os::unix::fs::OpenOptionsExt as _;
        create_private_dir(&self.dir)?;
        let io = |source| StoreError::Io {
            path: path.clone(),
            source,
        };
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(io)?;
        file.lock().map_err(io)?;
        Ok(RulesLock { _file: file })
    }
}

/// The rules that [`RuleStore::forget`] removes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForgetRules<'a> {
    /// Each rule of the key.
    All,
    /// Each rule with this target and this workspace. A rule of the same
    /// target in another workspace, or with no workspace, stays.
    Rule {
        /// The target of the rules.
        target: &'a Target,
        /// The workspace of the rules: `None` names the rules with no
        /// workspace.
        workspace: Option<&'a RulePath>,
    },
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test stops at the first failure
mod tests;
