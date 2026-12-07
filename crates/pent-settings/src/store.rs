//! The stores of pent: the rule files and the profiles.
//!
//! | Path | Content |
//! |---|---|
//! | `<state>/rules/<key>.toml` | The rules of one key (see `docs/design/pent.md`). |
//! | `<state>/profiles/<name>.toml` | A profile: a named set of rules. |
//! | `<state>/profiles/.uses.toml` | The profiles that each key uses. |
//!
//! `<config>` is `$XDG_CONFIG_HOME/pent` (default `~/.config/pent`) and
//! `<state>` is `$XDG_STATE_HOME/pent` (default `~/.local/state/pent`).
//!
//! Pent writes each file atomically, with the mode `0600`. The directories
//! get the mode `0700` when pent creates them.

use std::ffi::OsString;

use std::path::{Path, PathBuf};

use pent_rules::{RuleFileError, RuleKey, RulePath, RuleSet, Target};
use thiserror::Error;

use crate::private_file::write_atomic_private;

/// File extension of the rule files.
const RULES_EXTENSION: &str = "toml";
/// The largest rule file that pent reads: about 25,000 rules.
const MAX_RULES_LEN: u64 = 4 * 1024 * 1024;

/// The file of the links between the keys and the profiles, in the
/// directory of the profiles.
const LINKS_FILE: &str = ".uses.toml";

/// The lock file of [`LINKS_FILE`].
const LINKS_LOCK: &str = ".uses.lock";

/// The version of the file of the links.
const LINKS_VERSION: u32 = 1;

/// The profiles that each key uses (`PLAN.md`, step 8.3). At the start,
/// `pent run` adds the rules of each profile of its key to the rules of
/// the key, so a change of a profile reaches each key that uses it.
///
/// The file holds a version and a table of keys:
///
/// ```toml
/// version = 1
///
/// [uses]
/// cargo = ["rust-build"]
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileLinks {
    uses: std::collections::BTreeMap<RuleKey, Vec<RuleKey>>,
}

/// The file of the links is not valid.
#[derive(Debug, Error)]
pub enum LinksError {
    /// The text is not valid TOML, or it has an unknown field or a name
    /// that is not a valid key.
    #[error(transparent)]
    Toml(#[from] toml::de::Error),
    /// The file has a version that this pent does not know.
    #[error("the version {0} is not known")]
    Version(u32),
}

/// The form of the file of the links.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LinksDoc {
    version: u32,
    #[serde(default)]
    uses: std::collections::BTreeMap<RuleKey, Vec<RuleKey>>,
}

impl ProfileLinks {
    /// Parse the text of the file of the links.
    fn from_toml(text: &str) -> Result<Self, LinksError> {
        let doc: LinksDoc = toml::from_str(text)?;
        if doc.version != LINKS_VERSION {
            return Err(LinksError::Version(doc.version));
        }
        Ok(Self { uses: doc.uses })
    }

    /// The text of the file of the links.
    fn to_toml(&self) -> String {
        let doc = LinksDoc {
            version: LINKS_VERSION,
            uses: self.uses.clone(),
        };
        // A map of names to lists of names always encodes.
        toml::to_string(&doc).unwrap_or_default()
    }

    /// The profiles of `key`, in the order of their links.
    #[must_use]
    pub fn of(&self, key: &RuleKey) -> &[RuleKey] {
        self.uses.get(key).map_or(&[], Vec::as_slice)
    }

    /// The keys that use `profile`, in order.
    #[must_use]
    pub fn users(&self, profile: &RuleKey) -> Vec<RuleKey> {
        self.uses
            .iter()
            .filter(|(_, profiles)| profiles.contains(profile))
            .map(|(key, _)| key.clone())
            .collect()
    }

    /// Link `key` to `profile`. Returns false when the link exists.
    pub fn add(&mut self, key: &RuleKey, profile: &RuleKey) -> bool {
        let profiles = self.uses.entry(key.clone()).or_default();
        if profiles.contains(profile) {
            return false;
        }
        profiles.push(profile.clone());
        true
    }

    /// Remove the link of `key` to `profile`. Returns false when there was
    /// no such link.
    pub fn remove(&mut self, key: &RuleKey, profile: &RuleKey) -> bool {
        let Some(profiles) = self.uses.get_mut(key) else {
            return false;
        };
        let before = profiles.len();
        profiles.retain(|p| p != profile);
        let removed = profiles.len() != before;
        if profiles.is_empty() {
            self.uses.remove(key);
        }
        removed
    }

    /// Remove each link to `profile`. Returns the number of keys that lost
    /// it.
    pub fn remove_profile(&mut self, profile: &RuleKey) -> usize {
        let users = self.users(profile);
        for key in &users {
            self.remove(key, profile);
        }
        users.len()
    }
}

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

/// The pent directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PentDirs {
    /// The config directory: `$XDG_CONFIG_HOME/pent`, default
    /// `~/.config/pent`.
    pub config: PathBuf,
    /// The state directory: `$XDG_STATE_HOME/pent`, default
    /// `~/.local/state/pent`.
    pub state: PathBuf,
}

impl PentDirs {
    /// Each directory of pent that the environment can move: the runtime
    /// directory, and the config and the state directory when they are
    /// known. pentd (the pent class) and the sandbox (the automatic grant
    /// of the directory of a command) take this one list.
    #[must_use]
    pub fn all_from_env() -> Vec<PathBuf> {
        Self::all_of(Self::from_env().as_ref(), &crate::RuntimeDir::from_env())
    }

    /// The list of [`PentDirs::all_from_env`] for the given values.
    #[must_use]
    pub fn all_of(dirs: Option<&Self>, runtime: &crate::RuntimeDir) -> Vec<PathBuf> {
        let mut all = vec![runtime.path().to_path_buf()];
        if let Some(dirs) = dirs {
            all.push(dirs.config.clone());
            all.push(dirs.state.clone());
        }
        all
    }

    /// Find the pent directories from the environment.
    ///
    /// Returns `None` when an XDG variable is not set and the home directory
    /// is not known.
    #[must_use]
    pub fn from_env() -> Option<Self> {
        Self::from_vars(
            std::env::var_os("XDG_CONFIG_HOME"),
            std::env::var_os("XDG_STATE_HOME"),
            dirs::home_dir(),
        )
    }

    /// Find the pent directories from the given values.
    ///
    /// A test calls this function instead of [`PentDirs::from_env`]: the
    /// environment belongs to the whole process, so a test that changes it
    /// races the other tests.
    ///
    /// The XDG Base Directory specification tells programs to ignore a value
    /// that is empty or not absolute. Pent does the same.
    pub fn from_vars(
        xdg_config: Option<OsString>,
        xdg_state: Option<OsString>,
        home: Option<PathBuf>,
    ) -> Option<Self> {
        let pick = |var: Option<OsString>, default: &str| -> Option<PathBuf> {
            match var.map(PathBuf::from) {
                Some(path) if path.is_absolute() => Some(path),
                _ => home.as_ref().map(|h| h.join(default)),
            }
        };
        Some(Self {
            config: pick(xdg_config, ".config")?.join("pent"),
            state: pick(xdg_state, ".local/state")?.join("pent"),
        })
    }

    /// The global settings file: `<config>/pent.toml`.
    #[must_use]
    pub fn global_config(&self) -> PathBuf {
        self.config.join("pent.toml")
    }

    /// The directory of the rule files: `<state>/rules`.
    #[must_use]
    pub fn rules_dir(&self) -> PathBuf {
        self.state.join("rules")
    }

    /// The directory of the profiles: `<state>/profiles` (`PLAN.md`, step
    /// 8.3).
    #[must_use]
    pub fn profiles_dir(&self) -> PathBuf {
        self.state.join("profiles")
    }
}

/// The rule files: one TOML file for each key in `<state>/rules/`.
///
/// pentd is the only writer. A user can read and edit a file. Pent reads it
/// again at each load, and a change keeps the comments of the user (see
/// [`RuleSet::update_toml`]).
#[derive(Debug, Clone)]
pub struct RuleStore {
    dir: PathBuf,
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

    /// The path of the file of the links. Its name starts with `.`, so it
    /// is never a profile.
    #[must_use]
    pub fn links_path(&self) -> PathBuf {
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
        let rules = RuleSet::from_toml(key.clone(), &text).map_err(|source| StoreError::Rules {
            path,
            source: Box::new(source),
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
        let text = match &old {
            Some(old) => rules.update_toml(old),
            None => rules.to_toml(),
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
    /// [`RuleStore::update`]. Returns the path of the file.
    ///
    /// # Errors
    /// Returns the errors of [`RuleStore::update`].
    pub fn save(&self, rules: &RuleSet) -> Result<PathBuf, StoreError> {
        self.update(&rules.key, |set| set.rules.clone_from(&rules.rules))?;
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
            .update_toml(&old)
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

/// Read a file of the store: the rules or the links. A missing file gives
/// `None`.
///
/// This policy is strict on purpose: the rules decide what a program can
/// do, and pent writes these files itself. The read does not follow a
/// symbolic link (`O_NOFOLLOW`), accepts only a regular file, does not block
/// on a FIFO (`O_NONBLOCK`) and stops at [`MAX_RULES_LEN`] bytes. A config
/// file has a different policy (`read_config_file` in the loader).
fn read_store_file(path: &Path) -> Result<Option<Vec<u8>>, StoreError> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let io_err = |source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    };
    let not_regular = || StoreError::NotRegular {
        path: path.to_path_buf(),
    };
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Err(not_regular()),
        Err(e) => return Err(io_err(e)),
    };
    if !file.metadata().map_err(io_err)?.is_file() {
        return Err(not_regular());
    }
    let mut bytes = Vec::new();
    file.take(MAX_RULES_LEN.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(io_err)?;
    if u64::try_from(bytes.len()).map_or(true, |len| len > MAX_RULES_LEN) {
        return Err(StoreError::TooLarge {
            path: path.to_path_buf(),
            max_len: MAX_RULES_LEN,
        });
    }
    Ok(Some(bytes))
}

/// Read a text file of the store. A missing file gives `None`.
fn read_store_text(path: &Path) -> Result<Option<String>, StoreError> {
    read_store_file(path)?
        .map(|bytes| {
            String::from_utf8(bytes).map_err(|_| StoreError::NotUtf8 {
                path: path.to_path_buf(),
            })
        })
        .transpose()
}

/// Remove a file. Returns `true` when the file existed.
fn remove_optional(path: &Path) -> Result<bool, StoreError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(StoreError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// The entries of a directory. A missing directory has no entries.
fn read_dir_optional(dir: &Path) -> Result<Vec<PathBuf>, StoreError> {
    let io_err = |source| StoreError::Io {
        path: dir.to_path_buf(),
        source,
    };
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io_err(e)),
    };
    entries
        .map(|entry| entry.map(|e| e.path()).map_err(io_err))
        .collect()
}

/// Create `dir` and its missing parents with the mode `0700`.
fn create_private_dir(dir: &Path) -> Result<(), StoreError> {
    crate::private_file::create_private_dir(dir).map_err(|source| StoreError::Io {
        path: dir.to_path_buf(),
        source,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn dirs_use_xdg_variables_and_defaults() {
        let home = Some(PathBuf::from("/home/u"));
        let d = PentDirs::from_vars(None, None, home.clone()).unwrap();
        assert_eq!(d.config, PathBuf::from("/home/u/.config/pent"));
        assert_eq!(d.state, PathBuf::from("/home/u/.local/state/pent"));
        assert_eq!(
            d.global_config(),
            PathBuf::from("/home/u/.config/pent/pent.toml")
        );

        let d = PentDirs::from_vars(Some("/c".into()), Some("/s".into()), home.clone()).unwrap();
        assert_eq!(d.config, PathBuf::from("/c/pent"));
        assert_eq!(d.state, PathBuf::from("/s/pent"));

        // A relative or empty value is ignored.
        let d = PentDirs::from_vars(Some("rel".into()), Some("".into()), home).unwrap();
        assert_eq!(d.config, PathBuf::from("/home/u/.config/pent"));
        assert_eq!(d.state, PathBuf::from("/home/u/.local/state/pent"));

        assert!(PentDirs::from_vars(None, Some("/s".into()), None).is_none());
        assert!(PentDirs::from_vars(Some("/c".into()), Some("/s".into()), None).is_some());
    }

    /// The one list of the directories of pent: the runtime directory, and
    /// the config and the state directory when they are known.
    #[test]
    fn the_list_of_pent_dirs_holds_the_runtime_config_and_state() {
        let runtime = crate::RuntimeDir::from_var(Some("/run/user/1000".into()), 1000);
        let d = PentDirs::from_vars(Some("/c".into()), Some("/s".into()), None).unwrap();
        assert_eq!(
            PentDirs::all_of(Some(&d), &runtime),
            [
                runtime.path().to_path_buf(),
                PathBuf::from("/c/pent"),
                PathBuf::from("/s/pent")
            ]
        );
        assert_eq!(
            PentDirs::all_of(None, &runtime),
            [runtime.path().to_path_buf()]
        );
    }

    /// Only a missing file gives no rules. Another I/O error is an error,
    /// so a rule file that pent cannot read never looks absent.
    #[test]
    fn a_file_that_pent_cannot_read_is_an_error_and_not_an_absence() {
        let root = tempfile::tempdir().unwrap();
        let store = RuleStore::new(&PentDirs {
            config: root.path().join("config/pent"),
            state: root.path().join("state/pent"),
        });
        let key: RuleKey = "claude".parse().unwrap();
        assert!(store.load(&key).unwrap().rules.is_empty());
        // A directory at the path of the file: the read fails, and it is
        // not a missing file.
        std::fs::create_dir_all(store.path(&key)).unwrap();
        assert!(store.load(&key).is_err());
    }

    /// `from_env` reads the XDG variables of the process and falls back to
    /// the home directory.
    #[test]
    fn from_env_uses_the_variables_of_the_process() {
        let expected = PentDirs::from_vars(
            std::env::var_os("XDG_CONFIG_HOME"),
            std::env::var_os("XDG_STATE_HOME"),
            dirs::home_dir(),
        );
        assert_eq!(PentDirs::from_env(), expected);
    }
    mod rules {
        use super::*;
        use pent_rules::{Decision, PathWidth, Rule, RulePath, Source, Target};
        use std::os::unix::fs::PermissionsExt as _;
        use std::time::{Duration, SystemTime};

        fn rules_fixture() -> (tempfile::TempDir, RuleStore) {
            let root = tempfile::tempdir().unwrap();
            let store = RuleStore::new(&PentDirs {
                config: root.path().join("config/pent"),
                state: root.path().join("state/pent"),
            });
            (root, store)
        }

        fn key(s: &str) -> RuleKey {
            s.parse().unwrap()
        }

        fn profiles_fixture() -> (tempfile::TempDir, RuleStore, RuleStore) {
            let root = tempfile::tempdir().unwrap();
            let dirs = PentDirs {
                config: root.path().join("config/pent"),
                state: root.path().join("state/pent"),
            };
            (root, RuleStore::new(&dirs), RuleStore::profiles(&dirs))
        }

        /// A profile is a rule file in its own directory: it never shows
        /// as a key, and the file of the links is never a profile.
        #[test]
        fn a_profile_is_a_rule_file_apart_from_the_keys() {
            let (_root, keys, profiles) = profiles_fixture();
            let mut set = sample("cargo");
            set.key = key("rust-build");
            profiles.save(&set).unwrap();
            profiles
                .update_links(|l| l.add(&key("cargo"), &key("rust-build")))
                .unwrap();
            assert_eq!(profiles.keys().unwrap(), [key("rust-build")]);
            assert!(keys.keys().unwrap().is_empty());
            assert_eq!(profiles.load(&key("rust-build")).unwrap().rules, set.rules);
            assert!(profiles
                .links_path()
                .ends_with("state/pent/profiles/.uses.toml"));
        }

        #[test]
        fn the_links_survive_the_file_and_keep_their_order() {
            let (_root, _keys, profiles) = profiles_fixture();
            assert_eq!(profiles.links().unwrap(), ProfileLinks::default());
            let added = profiles
                .update_links(|l| {
                    [
                        l.add(&key("cargo"), &key("rust")),
                        l.add(&key("cargo"), &key("c-tools")),
                        l.add(&key("cargo"), &key("rust")),
                        l.add(&key("make"), &key("c-tools")),
                    ]
                })
                .unwrap();
            assert_eq!(added, [true, true, false, true]);
            let links = profiles.links().unwrap();
            assert_eq!(links.of(&key("cargo")), [key("rust"), key("c-tools")]);
            assert_eq!(links.users(&key("c-tools")), [key("cargo"), key("make")]);
            assert!(links.of(&key("npm")).is_empty());
            let gone = profiles
                .update_links(|l| l.remove_profile(&key("c-tools")))
                .unwrap();
            assert_eq!(gone, 2);
            let links = profiles.links().unwrap();
            assert_eq!(links.of(&key("cargo")), [key("rust")]);
            assert!(links.of(&key("make")).is_empty());
            let text = std::fs::read_to_string(profiles.links_path()).unwrap();
            assert!(!text.contains("make"), "an empty list goes: {text}");
            let mode = std::fs::metadata(profiles.links_path())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        #[test]
        fn a_bad_file_of_links_is_an_error() {
            let (_root, _keys, profiles) = profiles_fixture();
            std::fs::create_dir_all(profiles.links_path().parent().unwrap()).unwrap();
            for text in [
                "version = 2\n",
                "version = 1\nother = 1\n",
                "version = 1\n[uses]\n\"../x\" = [\"rust\"]\n",
                "version = 1\n[uses]\ncargo = [\"a/b\"]\n",
            ] {
                std::fs::write(profiles.links_path(), text).unwrap();
                assert!(
                    matches!(profiles.links(), Err(StoreError::Links { .. })),
                    "{text}"
                );
                // pent does not write over a file that it cannot read.
                assert!(profiles
                    .update_links(|l| l.add(&key("a"), &key("b")))
                    .is_err());
                assert_eq!(
                    std::fs::read_to_string(profiles.links_path()).unwrap(),
                    text
                );
            }
        }

        #[test]
        fn forget_keeps_the_other_rules_and_removes_an_empty_file() {
            let (_root, store) = rules_fixture();
            let set = sample("cargo");
            assert!(set.rules.len() >= 2);
            store.save(&set).unwrap();
            let first = set.rules[0].target.clone();
            let one = ForgetRules::Rule {
                target: &first,
                workspace: None,
            };
            assert_eq!(store.forget(&key("cargo"), one).unwrap(), 1);
            let left = store.load(&key("cargo")).unwrap();
            assert_eq!(left.rules.len(), set.rules.len() - 1);
            assert!(left.rules.iter().all(|r| r.target != first));
            // The same target again: nothing goes, and the file stays.
            assert_eq!(store.forget(&key("cargo"), one).unwrap(), 0);
            assert!(store.path(&key("cargo")).exists());
            // Each rule: the file goes too.
            assert_eq!(
                store.forget(&key("cargo"), ForgetRules::All).unwrap(),
                set.rules.len() - 1
            );
            assert!(!store.path(&key("cargo")).exists());
            assert!(store.keys().unwrap().is_empty());
            // A key with no file gets no file.
            assert_eq!(store.forget(&key("node"), ForgetRules::All).unwrap(), 0);
            assert!(!store.path(&key("node")).exists());
        }

        /// A forget of one rule removes only the rules of its target in its
        /// workspace: the rule of the same target in another workspace, and
        /// the rule with no workspace, stay.
        #[test]
        fn forget_of_one_rule_keeps_the_other_workspaces() {
            let (_root, store) = rules_fixture();
            let mut set = sample("cargo");
            let base = set.rules[0].clone();
            let app = RulePath::new("/srv/app").unwrap();
            let other = RulePath::new("/srv/other").unwrap();
            let mut in_app = base.clone();
            in_app.workspace = Some(app.clone());
            let mut in_other = base.clone();
            in_other.workspace = Some(other.clone());
            set.rules = vec![base.clone(), in_app.clone(), in_other.clone()];
            store.save(&set).unwrap();
            let forget_app = ForgetRules::Rule {
                target: &base.target,
                workspace: Some(&app),
            };
            assert_eq!(store.forget(&key("cargo"), forget_app).unwrap(), 1);
            assert_eq!(
                store.load(&key("cargo")).unwrap().rules,
                [base.clone(), in_other.clone()]
            );
            let forget_none = ForgetRules::Rule {
                target: &base.target,
                workspace: None,
            };
            assert_eq!(store.forget(&key("cargo"), forget_none).unwrap(), 1);
            assert_eq!(store.load(&key("cargo")).unwrap().rules, [in_other]);
        }

        fn sample(k: &str) -> RuleSet {
            let mut set = RuleSet::new(key(k));
            set.rules.push(Rule {
                target: Target::File {
                    kind: pent_rules::FileKind::Read,
                    width: PathWidth::Subtree(RulePath::new("/home/u/.cargo").unwrap()),
                },
                decision: Decision::Allow,
                source: Source::Human,
                created: SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_348_800),
                workspace: None,
            });
            set.rules.push(Rule {
                target: Target::Domain("*.npmjs.org".parse().unwrap()),
                decision: Decision::Deny,
                source: Source::Model,
                created: SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_348_801),
                workspace: None,
            });
            set
        }

        #[test]
        fn the_rules_survive_a_round_trip_in_a_private_file() {
            let (_root, store) = rules_fixture();
            let set = sample("claude");
            let path = store.save(&set).unwrap();
            assert!(path.ends_with("state/pent/rules/claude.toml"), "{path:?}");
            assert_eq!(store.load(&key("claude")).unwrap(), set);

            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(path.parent().unwrap()), 0o700);

            // A second save replaces the file and leaves no temporary file.
            // The lock files stay, with the mode 0600.
            store.save(&sample("claude")).unwrap();
            store.save(&sample("cargo")).unwrap();
            let mut names: Vec<_> = std::fs::read_dir(path.parent().unwrap())
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            assert_eq!(
                names,
                [".cargo.lock", ".claude.lock", "cargo.toml", "claude.toml"]
            );
            assert_eq!(mode(&path.with_file_name(".claude.lock")), 0o600);
            assert_eq!(store.keys().unwrap(), vec![key("cargo"), key("claude")]);
        }

        #[test]
        fn a_missing_file_gives_no_rules_and_remove_reports_it() {
            let (_root, store) = rules_fixture();
            assert_eq!(
                store.load(&key("claude")).unwrap(),
                RuleSet::new(key("claude"))
            );
            assert!(store.keys().unwrap().is_empty());
            assert!(!store.remove(&key("claude")).unwrap());
            store.save(&sample("claude")).unwrap();
            assert!(store.remove(&key("claude")).unwrap());
            assert!(store.keys().unwrap().is_empty());
        }

        #[test]
        fn a_hand_edit_is_read_at_the_next_load() {
            let (_root, store) = rules_fixture();
            let path = store.save(&sample("claude")).unwrap();
            let text = std::fs::read_to_string(&path).unwrap();
            let edited = text.replace("decision = \"deny\"", "decision = \"allow\"")
                + "\n# a note of the user\n[[rule]]\nkind = \"localhost\"\nport = 5432\n\
                   decision = \"allow\"\nsource = \"human\"\ncreated = 2026-11-22T13:00:00+01:00\n";
            std::fs::write(&path, edited).unwrap();
            let set = store.load(&key("claude")).unwrap();
            assert_eq!(set.rules.len(), 3);
            assert!(set.rules.iter().all(|r| r.decision == Decision::Allow));
        }

        #[test]
        fn a_bad_file_is_an_error_that_names_the_file_and_the_field() {
            let (_root, store) = rules_fixture();
            let path = store.save(&sample("claude")).unwrap();
            let text = std::fs::read_to_string(&path).unwrap();
            std::fs::write(
                &path,
                text.replace("source = \"human\"", "colour = \"red\""),
            )
            .unwrap();
            let err = store.load(&key("claude")).unwrap_err();
            assert!(matches!(err, StoreError::Rules { .. }), "{err:?}");
            let message = err.to_string();
            assert!(message.contains("claude.toml"), "{message}");
            assert!(message.contains("colour"), "{message}");

            std::fs::write(&path, [0xff, 0xfe]).unwrap();
            assert!(matches!(
                store.load(&key("claude")),
                Err(StoreError::NotUtf8 { .. })
            ));
        }

        #[test]
        fn a_symbolic_link_at_the_path_is_not_followed() {
            let (root, store) = rules_fixture();
            let path = store.save(&sample("claude")).unwrap();
            let target = root.path().join("elsewhere.toml");
            std::fs::write(&target, sample("claude").to_toml().unwrap()).unwrap();
            std::fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink(&target, &path).unwrap();

            // The load and the update refuse the link, also when the target
            // is valid, and the target does not change.
            let before = std::fs::read(&target).unwrap();
            assert!(matches!(
                store.load(&key("claude")),
                Err(StoreError::NotRegular { .. })
            ));
            assert!(matches!(
                store.save(&RuleSet::new(key("claude"))),
                Err(StoreError::NotRegular { .. })
            ));
            assert_eq!(std::fs::read(&target).unwrap(), before);
        }

        #[test]
        fn a_link_that_appears_during_an_update_is_replaced() {
            let (root, store) = rules_fixture();
            let path = store.save(&sample("claude")).unwrap();
            let target = root.path().join("elsewhere.toml");
            std::fs::write(&target, "keep").unwrap();

            // The change runs between the read and the write. It puts a link
            // at the path, as a race would.
            store
                .update(&key("claude"), |set| {
                    set.rules.pop();
                    std::fs::remove_file(&path).unwrap();
                    std::os::unix::fs::symlink(&target, &path).unwrap();
                })
                .unwrap();
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
            assert!(std::fs::symlink_metadata(&path).unwrap().is_file());
            assert_eq!(store.load(&key("claude")).unwrap().rules.len(), 1);
        }

        #[test]
        fn a_directory_or_a_fifo_at_the_path_is_refused_at_once() {
            let (_root, store) = rules_fixture();
            let path = store.path(&key("claude"));
            std::fs::create_dir_all(&path).unwrap();
            assert!(matches!(
                store.load(&key("claude")),
                Err(StoreError::NotRegular { .. })
            ));

            // A blocking open of a FIFO waits for a writer forever. The load
            // must return at once.
            let fifo = store.path(&key("fifo"));
            let c_path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
            // SAFETY: `c_path` is a valid C string that lives for the call.
            let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
            assert_eq!(rc, 0, "mkfifo: {}", std::io::Error::last_os_error());
            assert!(matches!(
                store.load(&key("fifo")),
                Err(StoreError::NotRegular { .. })
            ));
            assert_eq!(store.keys().unwrap(), vec![]);
        }

        #[test]
        fn a_file_above_the_limit_is_refused() {
            let (_root, store) = rules_fixture();
            let path = store.save(&sample("claude")).unwrap();
            let mut text = std::fs::read_to_string(&path).unwrap();
            let len = usize::try_from(MAX_RULES_LEN).unwrap();
            text.push_str(&"#".repeat(len));
            std::fs::write(&path, text).unwrap();
            assert!(matches!(
                store.load(&key("claude")),
                Err(StoreError::TooLarge { .. })
            ));
        }

        #[test]
        fn a_save_keeps_the_comments_of_the_user() {
            let (_root, store) = rules_fixture();
            let path = store.save(&sample("claude")).unwrap();
            let text = std::fs::read_to_string(&path).unwrap();
            let edited =
                text.replacen("[[rule]]", "# why I allow cargo\n[[rule]]", 1) + "# the end\n";
            std::fs::write(&path, &edited).unwrap();

            // Forget the domain rule.
            store
                .update(&key("claude"), |set| {
                    set.rules.retain(|r| !matches!(r.target, Target::Domain(_)));
                })
                .unwrap();
            let after = std::fs::read_to_string(&path).unwrap();
            assert!(after.contains("# why I allow cargo"), "{after}");
            assert!(after.contains("# the end"), "{after}");
            assert!(!after.contains("npmjs"), "{after}");
            assert!(after.starts_with("# The rules of pent"), "{after}");
        }

        #[test]
        fn an_update_sees_an_edit_that_came_after_a_load() {
            let (_root, store) = rules_fixture();
            let path = store.save(&sample("claude")).unwrap();
            let loaded = store.load(&key("claude")).unwrap();
            assert_eq!(loaded.rules.len(), 2);

            // The user adds a rule after the load.
            let mut text = std::fs::read_to_string(&path).unwrap();
            text.push_str(
                "\n[[rule]]\nkind = \"localhost\"\nport = 5432\ndecision = \"allow\"\n\
                 source = \"human\"\ncreated = 2026-11-22T13:00:00Z\n",
            );
            std::fs::write(&path, text).unwrap();

            let count = store
                .update(&key("claude"), |set| {
                    set.rules.push(sample("x").rules.remove(0));
                    set.rules.len()
                })
                .unwrap();
            assert_eq!(count, 4);
            assert_eq!(store.load(&key("claude")).unwrap().rules.len(), 4);
        }

        #[test]
        fn parallel_updates_lose_no_rule() {
            let (_root, store) = rules_fixture();
            let threads: Vec<_> = (1..=16_u16)
                .map(|port| {
                    let store = store.clone();
                    std::thread::spawn(move || {
                        store
                            .update(&key("claude"), |set| {
                                set.rules.push(Rule {
                                    target: Target::Localhost(
                                        std::num::NonZeroU16::new(port).unwrap(),
                                    ),
                                    decision: Decision::Allow,
                                    source: Source::Human,
                                    created: SystemTime::UNIX_EPOCH,
                                    workspace: None,
                                });
                            })
                            .unwrap();
                    })
                })
                .collect();
            for t in threads {
                t.join().unwrap();
            }
            assert_eq!(store.load(&key("claude")).unwrap().rules.len(), 16);
        }

        #[test]
        fn a_file_with_a_name_that_is_not_a_key_or_not_a_file_is_skipped() {
            let (root, store) = rules_fixture();
            let path = store.save(&sample("claude")).unwrap();
            let dir = path.parent().unwrap();
            std::fs::write(dir.join(".hidden.toml"), "").unwrap();
            std::fs::write(dir.join("notes.txt"), "").unwrap();
            std::fs::create_dir(dir.join("adir.toml")).unwrap();
            let target = root.path().join("t.toml");
            std::fs::write(&target, sample("linked").to_toml().unwrap()).unwrap();
            std::os::unix::fs::symlink(&target, dir.join("linked.toml")).unwrap();
            assert_eq!(store.keys().unwrap(), vec![key("claude")]);
        }
    }
}
