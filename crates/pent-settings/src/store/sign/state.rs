//! The state of the project policies: for each folder, the time of the
//! newest valid signature and a copy of the content that it signed.
//!
//! The files are in `<state>/projects/`, with a name from the hash of the
//! folder. The state directory of pent is hidden in the sandbox, so no
//! program there can change the time or the copy.

use std::path::{Path, PathBuf};

use ssh_key::sha2::{Digest as _, Sha256};

use super::super::file::{create_private_dir, read_store_text, remove_optional};
use super::SignError;
use crate::private_file::write_atomic_private;

/// The directory of the state, below the state directory of pent.
const STATE_DIR: &str = "projects";

/// The last verified policy of a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The time of its signature, in seconds since 1970.
    pub time: u64,
    /// The text that the signature covers.
    pub text: String,
}

/// The state of the project policies.
#[derive(Debug, Clone)]
pub struct ProjectState {
    dir: PathBuf,
}

impl ProjectState {
    /// The state in the state directory `state` of pent.
    #[must_use]
    pub fn new(state: &Path) -> Self {
        Self {
            dir: state.join(STATE_DIR),
        }
    }

    /// The file of the folder `folder`.
    fn file(&self, folder: &Path) -> PathBuf {
        let hash = Sha256::digest(folder.as_os_str().as_encoded_bytes());
        let name: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        self.dir.join(format!("{name}.toml"))
    }

    /// The last verified policy of `folder`, or `None` when pent saw no
    /// valid signature for it.
    ///
    /// # Errors
    /// Returns an error when the file cannot be read or is not valid.
    pub fn load(&self, folder: &Path) -> Result<Option<Verified>, SignError> {
        let path = self.file(folder);
        let Some(text) = read_store_text(&path)? else {
            return Ok(None);
        };
        let bad = || SignError::Io {
            path: path.clone(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, "not a state file"),
        };
        let (head, copy) = text.split_once("\n\n").ok_or_else(bad)?;
        let mut lines = head.lines();
        let same_folder = lines.next() == Some(&*format!("folder {}", folder.display()));
        let time = lines
            .next()
            .and_then(|l| l.strip_prefix("time "))
            .and_then(|t| t.parse().ok())
            .filter(|_| same_folder)
            .ok_or_else(bad)?;
        Ok(Some(Verified {
            time,
            text: copy.to_string(),
        }))
    }

    /// Keep `verified` as the last verified policy of `folder`.
    ///
    /// # Errors
    /// Returns an error when the file cannot be written.
    pub fn save(&self, folder: &Path, verified: &Verified) -> Result<(), SignError> {
        create_private_dir(&self.dir)?;
        let path = self.file(folder);
        let text = format!(
            "folder {}\ntime {}\n\n{}",
            folder.display(),
            verified.time,
            verified.text
        );
        write_atomic_private(&path, text.as_bytes())
            .map_err(|source| SignError::Io { path, source })
    }

    /// Forget the last verified policy of `folder`. Returns true when pent
    /// had one.
    ///
    /// # Errors
    /// Returns an error when the file cannot be removed.
    pub fn forget(&self, folder: &Path) -> Result<bool, SignError> {
        Ok(remove_optional(&self.file(folder))?)
    }
}
