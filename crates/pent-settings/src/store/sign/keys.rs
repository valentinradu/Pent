//! The key of the user and the allowed signers.
//!
//! `pent key init` makes `<config>/keys/id_ed25519` (mode 0600) and adds its
//! public key to `<config>/allowed_signers`, in the format of OpenSSH. The
//! config directory of pent is hidden in the sandbox, so no program there
//! can read the key or change the list. Pent never signs with a key of
//! `ssh-agent`: a run can reach the socket of the agent.

use std::path::Path;

use ssh_key::{Algorithm, LineEnding, PrivateKey, PublicKey};

use super::super::file::{create_private_dir, read_store_text};
use super::{SignError, NAMESPACE};
use crate::private_file::write_atomic_private;

/// The key file, below the config directory.
pub const KEY_FILE: &str = "keys/id_ed25519";

/// The file of the allowed signers, below the config directory.
pub const SIGNERS_FILE: &str = "allowed_signers";

/// The name of the key of the user in the allowed signers.
const OWN_PRINCIPAL: &str = "me";

/// One allowed signer: its names and its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    /// The names of the line (the principals), as `me` or `rad@laptop`.
    pub principals: String,
    /// The public key.
    pub key: PublicKey,
}

/// The error of an SSH operation on `path`.
fn ssh_error(path: &Path) -> impl FnOnce(ssh_key::Error) -> SignError + '_ {
    move |source| SignError::Ssh {
        what: path.display().to_string(),
        source,
    }
}

/// The error of an I/O operation on `path`.
fn io_error(path: &Path) -> impl FnOnce(std::io::Error) -> SignError + '_ {
    move |source| SignError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Make a new Ed25519 key in `config`, and add its public key to the
/// allowed signers. Returns the public key.
///
/// # Errors
/// Returns an error when the key file exists already, or when a file
/// cannot be written.
pub fn init_key(config: &Path) -> Result<PublicKey, SignError> {
    let path = config.join(KEY_FILE);
    if std::fs::symlink_metadata(&path).is_ok() {
        return Err(SignError::KeyExists { path });
    }
    if let Some(dir) = path.parent() {
        create_private_dir(config)?;
        create_private_dir(dir)?;
    }
    let mut rng = ssh_key::rand_core::UnwrapErr(ssh_key::getrandom::SysRng);
    let key = PrivateKey::random(&mut rng, Algorithm::Ed25519).map_err(ssh_error(&path))?;
    let text = key.to_openssh(LineEnding::LF).map_err(ssh_error(&path))?;
    write_atomic_private(&path, text.as_bytes()).map_err(io_error(&path))?;
    let public = key.public_key().clone();
    let line = public.to_openssh().map_err(ssh_error(&path))?;
    let pub_path = path.with_extension("pub");
    write_atomic_private(&pub_path, format!("{line}\n").as_bytes()).map_err(io_error(&pub_path))?;
    let signers = config.join(SIGNERS_FILE);
    let mut list = read_store_text(&signers)?.unwrap_or_default();
    if !list.is_empty() && !list.ends_with('\n') {
        list.push('\n');
    }
    list.push_str(&format!(
        "{OWN_PRINCIPAL} namespaces=\"{NAMESPACE}\" {line}\n"
    ));
    write_atomic_private(&signers, list.as_bytes()).map_err(io_error(&signers))?;
    Ok(public)
}

/// The key of the user in `config`.
///
/// # Errors
/// Returns `SignError::NoKey` when the key file is missing, and an error
/// when it is not a valid key.
pub fn load_key(config: &Path) -> Result<PrivateKey, SignError> {
    let path = config.join(KEY_FILE);
    let text = read_store_text(&path)?.ok_or_else(|| SignError::NoKey { path: path.clone() })?;
    PrivateKey::from_openssh(text).map_err(ssh_error(&path))
}

/// The allowed signers in `config`: each line `PRINCIPALS [OPTIONS] TYPE
/// KEY [COMMENT]`. A line with a `namespaces=` option that does not name
/// `pent-policy` is skipped, as `ssh-keygen -Y verify` does. A missing file
/// gives no signer.
///
/// # Errors
/// Returns an error when the file cannot be read or a key is not valid.
pub fn load_signers(config: &Path) -> Result<Vec<Signer>, SignError> {
    let path = config.join(SIGNERS_FILE);
    let Some(text) = read_store_text(&path)? else {
        return Ok(Vec::new());
    };
    let mut signers = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        let Some(at) = words
            .iter()
            .position(|w| w.starts_with("ssh-") || w.starts_with("sk-"))
        else {
            continue;
        };
        let options = words.get(1..at).unwrap_or_default();
        let other_namespace = options.iter().any(|o| {
            o.strip_prefix("namespaces=")
                .is_some_and(|list| !list.trim_matches('"').split(',').any(|n| n == NAMESPACE))
        });
        if other_namespace {
            continue;
        }
        let key_text = words.get(at..).unwrap_or_default().join(" ");
        let key = PublicKey::from_openssh(&key_text).map_err(ssh_error(&path))?;
        signers.push(Signer {
            principals: words.first().copied().unwrap_or_default().to_string(),
            key,
        });
    }
    Ok(signers)
}
