//! The directories of pent ([`PentDirs`]): the config and the state
//! directory, from the XDG variables or from the home directory.

use std::ffi::OsString;
use std::path::PathBuf;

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
    pub(crate) fn all_of(dirs: Option<&Self>, runtime: &crate::RuntimeDir) -> Vec<PathBuf> {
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
    pub(crate) fn global_config(&self) -> PathBuf {
        self.config.join("pent.toml")
    }

    /// The directory of the rule files: `<state>/rules`.
    #[must_use]
    pub fn rules_dir(&self) -> PathBuf {
        self.state.join("rules")
    }

    /// The directory of the profiles: `<state>/profiles`.
    #[must_use]
    pub fn profiles_dir(&self) -> PathBuf {
        self.state.join("profiles")
    }
}
