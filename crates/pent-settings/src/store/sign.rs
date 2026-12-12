//! The signatures of the project policies.
//!
//! A signature is an SSH signature (`sshsig`, the format of
//! `ssh-keygen -Y sign`) with the namespace `pent-policy`. The signed text
//! is a header and the exact bytes of `.pent.toml`:
//!
//! ```text
//! pent-policy 1
//! folder /home/u/projects/app
//! time 1765500000
//!
//! <the bytes of .pent.toml>
//! ```
//!
//! The folder binds the signature to one folder: a copy of the file and
//! its signature in another folder has no valid signature there. The time
//! stops a rollback: pent refuses a signature that is older than the
//! newest valid signature that it saw for the folder (see [`ProjectState`]).
//!
//! `.pent.toml.sig` holds the time on its first line and then the armored
//! signature:
//!
//! ```text
//! pent-policy-time: 1765500000
//! -----BEGIN SSH SIGNATURE-----
//! ...
//! -----END SSH SIGNATURE-----
//! ```

mod keys;
mod state;

pub use keys::{init_key, load_key, load_signers, Signer, KEY_FILE, SIGNERS_FILE};
pub use state::{ProjectState, Verified};

use std::path::{Path, PathBuf};

use ssh_key::{HashAlg, LineEnding, PrivateKey, SshSig};
use thiserror::Error;

/// The namespace of a policy signature.
pub const NAMESPACE: &str = "pent-policy";

/// The name of the signature file, next to `.pent.toml`.
pub const SIG_FILE: &str = ".pent.toml.sig";

/// The prefix of the line of the time in a signature file.
const TIME_PREFIX: &str = "pent-policy-time: ";

/// An error of a signature, of a key or of the state of a project.
#[derive(Debug, Error)]
pub enum SignError {
    /// An I/O operation failed.
    #[error("I/O error on {}: {source}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// The I/O error.
        source: std::io::Error,
    },
    /// A file of the store could not be read.
    #[error(transparent)]
    Store(#[from] super::StoreError),
    /// The key file is missing.
    #[error("{} is missing; run `pent key init`", path.display())]
    NoKey {
        /// The key file.
        path: PathBuf,
    },
    /// The key file exists already.
    #[error("{} exists already", path.display())]
    KeyExists {
        /// The key file.
        path: PathBuf,
    },
    /// A key, a signature or a file of keys is not valid.
    #[error("{what}: {source}")]
    Ssh {
        /// What pent read or made.
        what: String,
        /// The error of the SSH code.
        source: ssh_key::Error,
    },
    /// The signature file is missing.
    #[error("{SIG_FILE} is missing")]
    Missing,
    /// The signature file cannot be read: a link, a directory, a file
    /// that is too large or not UTF-8. A program can write it, so this is
    /// a problem of the signature, not of pent.
    #[error("{SIG_FILE} cannot be read: {0}")]
    SigFileUnreadable(#[source] super::StoreError),
    /// The path of the folder is not UTF-8. The signed text names the
    /// folder exactly, so pent signs only a folder with a UTF-8 path.
    #[error("the path of the folder is not UTF-8")]
    FolderNotUtf8,
    /// The signature file has no line with the time.
    #[error("{SIG_FILE} has no line `{TIME_PREFIX}SECONDS`")]
    NoTime,
    /// The signature has another namespace.
    #[error("the signature has the namespace {0:?}, not {NAMESPACE:?}")]
    Namespace(String),
    /// No trusted key made the signature.
    #[error("no key of the allowed signers made this signature")]
    UnknownSigner,
    /// The signature does not match the file, its folder or its time.
    #[error("the signature does not match the file in this folder")]
    BadSignature,
    /// The signature is older than the newest valid signature of the
    /// folder, or it has the same time for another text.
    #[error("the signature of {signed} is not newer than the signature of {newest} that pent saw for this folder")]
    Rollback {
        /// The time of this signature.
        signed: u64,
        /// The time of the newest valid signature.
        newest: u64,
    },
}

/// The signed text of the policy `text` in the folder `dir` at `time` (in
/// seconds since 1970). The header holds the raw bytes of the path, so two
/// folders never give the same text.
#[must_use]
pub fn signed_message(dir: &Path, time: u64, text: &[u8]) -> Vec<u8> {
    let mut message = format!("{NAMESPACE} 1\nfolder ").into_bytes();
    message.extend_from_slice(dir.as_os_str().as_encoded_bytes());
    message.extend_from_slice(format!("\ntime {time}\n\n").as_bytes());
    message.extend_from_slice(text);
    message
}

/// The content of a signature file.
#[derive(Debug, Clone)]
pub struct SigFile {
    /// The time of the signature, in seconds since 1970.
    pub time: u64,
    /// The signature.
    pub sig: SshSig,
}

impl SigFile {
    /// Parse the text of a signature file.
    ///
    /// # Errors
    /// Returns an error when the line of the time or the signature is not
    /// valid.
    pub fn parse(text: &str) -> Result<Self, SignError> {
        let (first, rest) = text.split_once('\n').ok_or(SignError::NoTime)?;
        let time = first
            .strip_prefix(TIME_PREFIX)
            .and_then(|t| t.trim().parse().ok())
            .ok_or(SignError::NoTime)?;
        let sig = SshSig::from_pem(rest.trim()).map_err(|source| SignError::Ssh {
            what: SIG_FILE.to_string(),
            source,
        })?;
        Ok(Self { time, sig })
    }

    /// The text of the signature file.
    ///
    /// # Errors
    /// Returns an error when the signature cannot be encoded.
    pub fn to_text(&self) -> Result<String, SignError> {
        let pem = self
            .sig
            .to_pem(LineEnding::LF)
            .map_err(|source| SignError::Ssh {
                what: "the signature".to_string(),
                source,
            })?;
        Ok(format!("{TIME_PREFIX}{}\n{pem}", self.time))
    }
}

/// Sign the policy `text` of the folder `dir` with `key` at `time`.
///
/// # Errors
/// Returns an error when the key cannot sign.
pub fn sign_policy(
    key: &PrivateKey,
    dir: &Path,
    text: &[u8],
    time: u64,
) -> Result<SigFile, SignError> {
    let message = signed_message(dir, time, text);
    let sig = key
        .sign(NAMESPACE, HashAlg::Sha512, &message)
        .map_err(|source| SignError::Ssh {
            what: "the signature".to_string(),
            source,
        })?;
    Ok(SigFile { time, sig })
}

/// Check that a key of `signers` signed the policy `text` of the folder
/// `dir` with `sig`. Returns the signer.
///
/// # Errors
/// Returns an error for another namespace, for a key that is not in
/// `signers`, and for a signature that does not match the text, the folder
/// or the time.
pub fn verify_policy<'a>(
    signers: &'a [Signer],
    dir: &Path,
    text: &[u8],
    sig: &SigFile,
) -> Result<&'a Signer, SignError> {
    if sig.sig.namespace() != NAMESPACE {
        return Err(SignError::Namespace(sig.sig.namespace().to_string()));
    }
    let signer = signers
        .iter()
        .find(|s| s.key.key_data() == sig.sig.public_key())
        .ok_or(SignError::UnknownSigner)?;
    let message = signed_message(dir, sig.time, text);
    signer
        .key
        .verify(NAMESPACE, &message, &sig.sig)
        .map_err(|_| SignError::BadSignature)?;
    Ok(signer)
}

/// The trust of the project policy of one folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trust {
    /// A valid signature covers the current file.
    Signed {
        /// The names of the signer in the allowed signers.
        signer: String,
        /// The time of the signature.
        time: u64,
    },
    /// The current file has no valid signature, and pent uses the last
    /// verified copy.
    Copy {
        /// Why the current file has no valid signature.
        problem: String,
        /// The verified copy.
        verified: Verified,
    },
    /// The file has no valid signature, and pent has no verified copy.
    Unsigned {
        /// Why the file has no valid signature.
        problem: String,
    },
}

/// The directories of a check: the config directory (the key and the
/// allowed signers) and the state of the projects.
#[derive(Debug, Clone)]
pub struct SignDirs {
    /// The config directory of pent.
    pub config: PathBuf,
    /// The state of the projects.
    pub state: ProjectState,
}

impl SignDirs {
    /// The directories in the directories of pent `dirs`.
    #[must_use]
    pub fn new(dirs: &super::PentDirs) -> Self {
        Self {
            config: dirs.config.clone(),
            state: ProjectState::new(&dirs.state),
        }
    }
}

/// Check the signature of the policy `text` in the folder `folder`. A valid
/// signature that is not older than the last one becomes the new verified
/// copy.
///
/// # Errors
/// Returns an error when a file of pent cannot be read or written. A
/// problem of the signature is not an error: it gives `Trust::Copy` or
/// `Trust::Unsigned`.
pub fn check_project(dirs: &SignDirs, folder: &Path, text: &str) -> Result<Trust, SignError> {
    if folder.to_str().is_none() {
        return Ok(Trust::Unsigned {
            problem: SignError::FolderNotUtf8.to_string(),
        });
    }
    let last = dirs.state.load(folder)?;
    let problem = match signature_of(dirs, folder, text, last.as_ref()) {
        Ok((signer, time)) => {
            let verified = Verified {
                time,
                text: text.to_string(),
            };
            if last.as_ref() != Some(&verified) {
                dirs.state.save(folder, &verified)?;
            }
            return Ok(Trust::Signed { signer, time });
        }
        Err(SignError::Store(e)) => return Err(SignError::Store(e)),
        Err(SignError::Io { path, source }) => return Err(SignError::Io { path, source }),
        Err(problem) => problem.to_string(),
    };
    Ok(match last {
        Some(verified) => Trust::Copy { problem, verified },
        None => Trust::Unsigned { problem },
    })
}

/// The signer and the time of a valid signature of `text` in `folder`.
fn signature_of(
    dirs: &SignDirs,
    folder: &Path,
    text: &str,
    last: Option<&Verified>,
) -> Result<(String, u64), SignError> {
    let sig_path = folder.join(SIG_FILE);
    let sig_text = super::file::read_store_text(&sig_path)
        .map_err(SignError::SigFileUnreadable)?
        .ok_or(SignError::Missing)?;
    let sig = SigFile::parse(&sig_text)?;
    let signers = load_signers(&dirs.config)?;
    let signer = verify_policy(&signers, folder, text.as_bytes(), &sig)?;
    if let Some(last) = last {
        // Each signature of a new text has a newer time (`sign_project`),
        // so the same time holds only the same text.
        if sig.time < last.time || (sig.time == last.time && text != last.text) {
            return Err(SignError::Rollback {
                signed: sig.time,
                newest: last.time,
            });
        }
    }
    Ok((signer.principals.clone(), sig.time))
}

/// Sign the policy `text` of `folder` with the key of the user at `now`,
/// write `.pent.toml.sig` and keep the text as the verified copy. The time
/// is always newer than the last verified copy, also with a clock that
/// goes back or two signatures in one second, so no older signature can
/// come back.
///
/// # Errors
/// Returns an error when the path of the folder is not UTF-8, when the key
/// is missing or not valid, or when a file cannot be written.
pub fn sign_project(
    dirs: &SignDirs,
    folder: &Path,
    text: &str,
    now: u64,
) -> Result<SigFile, SignError> {
    if folder.to_str().is_none() {
        return Err(SignError::FolderNotUtf8);
    }
    let key = load_key(&dirs.config)?;
    let last = dirs.state.load(folder)?;
    let time = match last {
        Some(l) if now <= l.time => l.time.saturating_add(1),
        _ => now,
    };
    let sig = sign_policy(&key, folder, text.as_bytes(), time)?;
    let path = folder.join(SIG_FILE);
    crate::private_file::write_atomic_private(&path, sig.to_text()?.as_bytes())
        .map_err(|source| SignError::Io { path, source })?;
    dirs.state.save(
        folder,
        &Verified {
            time,
            text: text.to_string(),
        },
    )?;
    Ok(sig)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)] // a test fails on a value that it must not get
mod tests;
