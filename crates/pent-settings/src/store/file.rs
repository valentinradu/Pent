//! The file operations of the store: a strict read of a file, the removal
//! of a file, the list of a directory and a private directory.

use std::path::{Path, PathBuf};

use super::{StoreError, MAX_RULES_LEN};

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
pub(super) fn read_store_text(path: &Path) -> Result<Option<String>, StoreError> {
    read_store_file(path)?
        .map(|bytes| {
            String::from_utf8(bytes).map_err(|_| StoreError::NotUtf8 {
                path: path.to_path_buf(),
            })
        })
        .transpose()
}

/// Remove a file. Returns `true` when the file existed.
pub(super) fn remove_optional(path: &Path) -> Result<bool, StoreError> {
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
pub(super) fn read_dir_optional(dir: &Path) -> Result<Vec<PathBuf>, StoreError> {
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
pub(super) fn create_private_dir(dir: &Path) -> Result<(), StoreError> {
    crate::private_file::create_private_dir(dir).map_err(|source| StoreError::Io {
        path: dir.to_path_buf(),
        source,
    })
}
