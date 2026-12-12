//! The text of one value in a rule file: a path with `~` and `/**`, a
//! domain width and a port.

use std::num::NonZeroU16;
use std::path::{Path, PathBuf};

use super::Problem;
use crate::rule::{DomainWidth, PathWidth, RulePath};

/// The end of a path that names a subtree.
const SUBTREE: &str = "/**";

/// Expand a leading `~` with `home`, and check the path.
///
/// # Errors
/// Returns `Problem::NoHome` for a `~` with no home directory, and
/// `Problem::Value` for a path that is not absolute and normal.
pub(super) fn rule_path(text: &str, home: Option<&Path>) -> Result<RulePath, Problem> {
    let path = match text.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => {
            let home = home.ok_or(Problem::NoHome)?;
            home.join(rest.trim_start_matches('/'))
        }
        _ => PathBuf::from(text),
    };
    RulePath::new(path).map_err(Problem::Value)
}

/// The width of a file entry: a path, or a path with `/**` for its
/// subtree. Only the end `/**` is a pattern; each other `*` is a part of a
/// name.
///
/// # Errors
/// Returns the errors of [`rule_path`].
pub(super) fn path_width(text: &str, home: Option<&Path>) -> Result<PathWidth, Problem> {
    match text.strip_suffix(SUBTREE) {
        Some("") => Ok(PathWidth::Subtree(rule_path("/", home)?)),
        Some(base) => Ok(PathWidth::Subtree(rule_path(base, home)?)),
        None => Ok(PathWidth::Exact(rule_path(text, home)?)),
    }
}

/// A Unix socket: one exact path.
///
/// # Errors
/// Returns `Problem::Pattern` for a path that ends with `/**`, and the
/// errors of [`rule_path`].
pub(super) fn socket(text: &str, home: Option<&Path>) -> Result<RulePath, Problem> {
    if text.ends_with(SUBTREE) {
        return Err(Problem::Pattern);
    }
    rule_path(text, home)
}

/// A domain width, as `example.com`, `*.example.com` or `**.example.com`.
///
/// # Errors
/// Returns `Problem::Value` for a width that is not valid.
pub(super) fn domain(text: &str) -> Result<DomainWidth, Problem> {
    text.parse::<DomainWidth>()
        .map_err(|e| Problem::Value(e.into()))
}

/// A port from 1 to 65535.
///
/// # Errors
/// Returns `Problem::Port` for another number.
pub(super) fn port(number: i64) -> Result<NonZeroU16, Problem> {
    u16::try_from(number)
        .ok()
        .and_then(NonZeroU16::new)
        .ok_or(Problem::Port(number))
}

/// The text of `path`: below `home` with `~`, else as it is.
///
/// # Errors
/// Returns `Problem::NotUtf8` for a path that is not UTF-8: a TOML string
/// cannot hold it.
pub(super) fn show_path(path: &RulePath, home: Option<&Path>) -> Result<String, Problem> {
    let path = path.as_path();
    let text = match home.and_then(|h| path.strip_prefix(h).ok()) {
        Some(rest) if rest.as_os_str().is_empty() => Some("~".to_string()),
        Some(rest) => rest.to_str().map(|r| format!("~/{r}")),
        None => path.to_str().map(str::to_string),
    };
    text.ok_or(Problem::NotUtf8)
}

/// The text of a file width: [`show_path`], with `/**` for a subtree.
///
/// # Errors
/// Returns `Problem::NotUtf8` for a path that is not UTF-8, and
/// `Problem::Pattern` for an exact path that ends with `/**`: the text
/// would name a subtree.
pub(super) fn show_width(width: &PathWidth, home: Option<&Path>) -> Result<String, Problem> {
    match width {
        PathWidth::Exact(path) => {
            let text = show_path(path, home)?;
            if text.ends_with(SUBTREE) {
                return Err(Problem::Pattern);
            }
            Ok(text)
        }
        PathWidth::Subtree(base) => {
            let text = show_path(base, home)?;
            Ok(if text == "/" {
                SUBTREE.to_string()
            } else {
                format!("{text}{SUBTREE}")
            })
        }
    }
}
