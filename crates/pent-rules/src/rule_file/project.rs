//! The project policy: `.pent.toml` in a folder. It can only narrow.
//!
//! ```toml
//! version = 2
//!
//! [files]
//! deny.read = ["./.env", "./secrets/**"]
//!
//! [network]
//! only = ["*.crates.io", "github.com"]
//! default = "ask"
//! ```
//!
//! An area has only `deny`, `only` and a `default` of `ask` or `deny`. A
//! path can start with `./`: the folder of the file. A key that allows (an
//! `allow` list, a default of `allow`) is an error: a project file cannot
//! allow.

use std::path::Path;

use toml_edit::{DocumentMut, Item, Value};

use super::global::PolicyBody;
use super::read::{at, body, check_version, with, DEFAULT, ONLY, WORKSPACE};
use super::{Problem, RuleFileError};
use crate::rule::{Area, PolicyVerdict};

/// The name of a project policy file.
pub const PROJECT_FILE: &str = ".pent.toml";

/// Parse the text of the project policy in the folder `dir`. `./` is
/// `dir`, and `home` expands a `~`.
///
/// # Errors
/// Returns an error if the text is not valid TOML, if it has no version or
/// another version, if a key or a value is not valid, or if a key allows.
/// The error names the place.
pub fn project_policy(
    text: &str,
    dir: &Path,
    home: Option<&Path>,
) -> Result<PolicyBody, RuleFileError> {
    let mut doc: DocumentMut = text.parse()?;
    check_version(&doc)?;
    for (key, item) in doc.as_table_mut().iter_mut() {
        let keys = vec![key.get().to_string()];
        if key.get() == "version" {
            continue;
        }
        if key.get() == WORKSPACE || Area::from_name(key.get()).is_none() {
            return Err(at(&keys, None, Problem::UnknownKey));
        }
        narrow_only(item, &keys)?;
        relative_paths(item, dir);
    }
    body(doc.as_table(), &[], home).map(PolicyBody::from)
}

/// Check that the area table `item` at `keys` only narrows.
fn narrow_only(item: &Item, keys: &[String]) -> Result<(), RuleFileError> {
    let Some(table) = item.as_table_like() else {
        return Err(at(keys, None, Problem::NotA("a table")));
    };
    for (key, value) in table.iter() {
        let keys = with(keys, key);
        let allows = match key {
            "allow" => true,
            DEFAULT => value.as_str() == Some(PolicyVerdict::Allow.name()),
            "deny" | ONLY => false,
            _ => return Err(at(&keys, None, Problem::UnknownKey)),
        };
        if allows {
            return Err(at(&keys, None, Problem::ProjectAllows));
        }
    }
    Ok(())
}

/// Replace each `./` path in the lists of `item` with a path in `dir`.
fn relative_paths(item: &mut Item, dir: &Path) {
    match item {
        Item::Value(value) => relative_values(value, dir),
        Item::Table(table) => {
            for (_, child) in table.iter_mut() {
                relative_paths(child, dir);
            }
        }
        Item::None | Item::ArrayOfTables(_) => {}
    }
}

/// Replace each `./` path in the value `value` with a path in `dir`.
fn relative_values(value: &mut Value, dir: &Path) {
    match value {
        Value::Array(array) => {
            for value in array.iter_mut() {
                relative_values(value, dir);
            }
        }
        Value::InlineTable(table) => {
            for (_, child) in table.iter_mut() {
                relative_values(child, dir);
            }
        }
        Value::String(text) => {
            let rest = match text.value().as_str() {
                "." => Some(String::new()),
                other => other.strip_prefix("./").map(str::to_string),
            };
            if let Some(rest) = rest {
                let full = dir.join(rest).to_string_lossy().into_owned();
                let decor = value.decor().clone();
                *value = Value::from(full);
                *value.decor_mut() = decor;
            }
        }
        _ => {}
    }
}
