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
/// KEY [COMMENT]`, as `ssh-keygen -Y verify` reads them, at the time now.
/// A missing file gives no signer. See [`parse_signers`] for the lines that
/// pent skips.
///
/// # Errors
/// Returns an error when the file cannot be read.
pub fn load_signers(config: &Path) -> Result<Vec<Signer>, SignError> {
    let path = config.join(SIGNERS_FILE);
    let Some(text) = read_store_text(&path)? else {
        return Ok(Vec::new());
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    Ok(parse_signers(&text, now))
}

/// Why pent skips a line of the allowed signers.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Skip {
    /// A `namespaces=` option that does not name `pent-policy`.
    OtherNamespace,
    /// `cert-authority`: pent does not take certificates.
    CertAuthority,
    /// The time `now` is outside `valid-after` and `valid-before`.
    NotValidNow,
    /// An option that pent does not know, or a time that it cannot read.
    Unknown(String),
}

/// Split the options of a line at each comma outside quotes.
fn split_options(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    for (i, c) in text.char_indices() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => {
                parts.push(text.get(start..i).unwrap_or_default());
                start = i.saturating_add(1);
            }
            _ => {}
        }
    }
    parts.push(text.get(start..).unwrap_or_default());
    parts
}

/// The days from 1970-01-01 to the date `y-m-d` of the Gregorian calendar.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y.saturating_sub(1) } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m.saturating_add(9)).rem_euclid(12);
    let doy = (153_i64.saturating_mul(mp).saturating_add(2)) / 5 + d.saturating_sub(1);
    let doe = yoe.saturating_mul(365) + yoe / 4 - yoe / 100 + doy;
    era.saturating_mul(146_097)
        .saturating_add(doe)
        .saturating_sub(719_468)
}

/// The time of a `valid-after` or `valid-before` value: `YYYYMMDD`,
/// `YYYYMMDDHHMM` or `YYYYMMDDHHMMSS`, with an optional `Z`. Pent reads
/// each time as UTC.
fn option_time(value: &str) -> Option<u64> {
    let digits = value.trim_matches('"').trim_end_matches('Z');
    if !digits.bytes().all(|b| b.is_ascii_digit()) || ![8, 12, 14].contains(&digits.len()) {
        return None;
    }
    let num = |range: std::ops::Range<usize>| -> Option<i64> {
        digits.get(range).and_then(|t| t.parse().ok()).or(Some(0))
    };
    let (y, m, d) = (num(0..4)?, num(4..6)?, num(6..8)?);
    let (hh, mm, ss) = (num(8..10)?, num(10..12)?, num(12..14)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    let secs = days_from_civil(y, m, d)
        .saturating_mul(86_400)
        .saturating_add(hh * 3600 + mm * 60 + ss);
    u64::try_from(secs).ok()
}

/// Why pent skips the options `options` at the time `now`, or `None` when
/// it takes the line.
fn skip_of(options: &str, now: u64) -> Option<Skip> {
    for option in split_options(options).into_iter().filter(|o| !o.is_empty()) {
        let (name, value) = option.split_once('=').unwrap_or((option, ""));
        match name.to_ascii_lowercase().as_str() {
            "namespaces" => {
                if !value.trim_matches('"').split(',').any(|n| n == NAMESPACE) {
                    return Some(Skip::OtherNamespace);
                }
            }
            "cert-authority" => return Some(Skip::CertAuthority),
            "valid-after" => match option_time(value) {
                Some(t) if now >= t => {}
                Some(_) => return Some(Skip::NotValidNow),
                None => return Some(Skip::Unknown(option.to_string())),
            },
            "valid-before" => match option_time(value) {
                Some(t) if now < t => {}
                Some(_) => return Some(Skip::NotValidNow),
                None => return Some(Skip::Unknown(option.to_string())),
            },
            _ => return Some(Skip::Unknown(option.to_string())),
        }
    }
    None
}

/// The allowed signers of the text `text` at the time `now`. Pent skips a
/// line with a `namespaces=` option that does not name `pent-policy`, as
/// `ssh-keygen -Y verify` does; a line with `cert-authority`; a line
/// outside its `valid-after` and `valid-before` times; and a line with an
/// option that pent does not know; and a line with a key that pent cannot
/// read (pent reads Ed25519 keys). The other lines stay valid.
pub(crate) fn parse_signers(text: &str, now: u64) -> Vec<Signer> {
    let mut signers = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        let Some(at) = words
            .iter()
            .skip(1)
            .position(|w| w.parse::<Algorithm>().is_ok())
            .map(|i| i.saturating_add(1))
        else {
            continue;
        };
        let options = words.get(1..at).unwrap_or_default().join(" ");
        if skip_of(&options, now).is_some() {
            continue;
        }
        let key_text = words.get(at..).unwrap_or_default().join(" ");
        let Ok(key) = PublicKey::from_openssh(&key_text) else {
            continue;
        };
        signers.push(Signer {
            principals: words.first().copied().unwrap_or_default().to_string(),
            key,
        });
    }
    signers
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests;
