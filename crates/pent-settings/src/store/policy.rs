//! The global policy file: `<config>/policy.toml`. Only the user writes it.

use std::path::{Path, PathBuf};

use pent_rules::GlobalPolicy;

use super::file::read_store_text;
use super::{PentDirs, StoreError};

/// The name of the global policy file in the config directory.
const POLICY_FILE: &str = "policy.toml";

impl PentDirs {
    /// The global policy file: `<config>/policy.toml`.
    #[must_use]
    pub fn global_policy(&self) -> PathBuf {
        self.config.join(POLICY_FILE)
    }
}

/// Read the global policy at `path`, or an empty policy when the file is
/// missing. `home` expands a `~`. Pent reads the file as a rule file: with
/// no link, only a regular file, and with the size limit.
///
/// # Errors
/// Returns `StoreError::Rules` for a file that is not valid, and the errors
/// of a read.
pub fn load_global_policy(path: &Path, home: Option<&Path>) -> Result<GlobalPolicy, StoreError> {
    let Some(text) = read_store_text(path)? else {
        return Ok(GlobalPolicy::default());
    };
    GlobalPolicy::from_toml(&text, home).map_err(|source| StoreError::Rules {
        path: path.to_path_buf(),
        source: Box::new(source),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests;
