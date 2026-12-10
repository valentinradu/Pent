//! The text of a process output and of a profile.

use std::process::Output;

use super::BoxError;

/// The string list `key` in the table `table` of a profile or a draft.
///
/// Returns an empty set when the table or the key is absent.
///
/// # Errors
/// Returns an error if the text is not valid TOML, or if the key is not a
/// list of strings.
pub fn rules(
    toml_text: &str,
    table: &str,
    key: &str,
) -> Result<std::collections::BTreeSet<String>, BoxError> {
    let doc: toml::Value = toml::from_str(toml_text)?;
    let Some(list) = doc.get(table).and_then(|t| t.get(key)) else {
        return Ok(std::collections::BTreeSet::new());
    };
    let list = list
        .as_array()
        .ok_or_else(|| format!("{table}.{key} is not a list"))?;
    list.iter()
        .map(|v| {
            v.as_str()
                .map(str::to_string)
                .ok_or_else(|| BoxError::from(format!("{table}.{key} has a non-string value")))
        })
        .collect()
}

/// The text of stdout.
pub fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The text of stderr.
pub fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Remove the terminal escape sequences and the carriage returns.
pub fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\u{1b}' => {
                if chars.peek() == Some(&'[') {
                    chars.next();
                    // A CSI sequence ends with a letter or `~`.
                    for n in chars.by_ref() {
                        if n.is_ascii_alphabetic() || n == '~' {
                            break;
                        }
                    }
                } else {
                    chars.next();
                }
            }
            '\r' => {}
            _ => out.push(c),
        }
    }
    out
}
