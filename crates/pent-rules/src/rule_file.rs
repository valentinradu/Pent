//! The rule file: the TOML form of a [`RuleSet`].
//!
//! Pent keeps one file for each key, `~/.local/state/pent/rules/<key>.toml`.
//! A user can read and edit it:
//!
//! ```toml
//! version = 1
//!
//! [[rule]]
//! kind = "read"
//! width = "subtree"
//! path = "/home/u/.cargo/registry"
//! decision = "allow"
//! source = "human"
//! created = 2026-11-22T12:00:00Z
//!
//! # Why I allow this.
//! [[rule]]
//! kind = "domain"
//! domain = "*.npmjs.org"
//! decision = "allow"
//! source = "human"
//! created = 2026-11-22T12:00:05Z
//! ```
//!
//! The kinds are `list`, `read`, `write` and `exec` (with `width` and
//! `path`), `domain` (with `domain`), `unix-socket` (with `path`) and
//! `localhost` (with `port`). Each rule can have a `workspace`, an absolute
//! path: then the rule holds only for a run in that workspace
//! ([`Rule::holds_in`](crate::rule::Rule::holds_in)). An unknown field, a
//! missing field and a field of another kind are errors. The date has whole seconds: pent drops a
//! fraction of a second when it reads the file.
//!
//! [`RuleSet::update_toml`] changes an existing file and keeps the comments
//! and the form of each rule that stays. The file does not hold the key: the
//! file name gives it.

use serde::{Deserialize, Serialize};
use toml::value::Datetime;
use toml_edit::{ArrayOfTables, DocumentMut, Item};

use crate::rule::{RuleError, RuleKey, RuleSet};

mod date;
mod entry;

pub use date::format_date;
use entry::Entry;
pub use entry::Kind;

/// The version of the format that this code reads and writes.
const VERSION: u32 = 1;

/// The name of the array of rules in the file.
const RULE_TABLE: &str = "rule";

/// The text at the start of each new file that pent writes.
const HEADER: &str = "\
# The rules of pent for one program. Each rule is one answer.
# You can edit this file, and pent keeps your comments.
# Remove a rule and pent asks again.

";

/// An error in a rule file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleFileError {
    /// The file is not valid TOML, or it has an unknown field. The message
    /// names the field and its line.
    #[error("{0}")]
    Syntax(#[from] toml::de::Error),
    /// The file has a version that this pent does not know. Pent checks the
    /// version before the fields, so a file of a newer pent gives this
    /// error and not an unknown field.
    #[error("the version {0} is not known; this pent reads version {VERSION}")]
    Version(u32),
    /// One rule is not valid.
    #[error("rule {index}: {source}")]
    Entry {
        /// The number of the rule in the file, from 1.
        index: usize,
        /// The problem.
        source: EntryError,
    },
    /// A date is before 1970 or after 9999, so TOML cannot hold it.
    #[error("the date of a rule is before 1970 or after 9999")]
    TimeOutOfRange,
    /// Pent cannot encode the rules as TOML.
    #[error("cannot encode the rules: {0}")]
    Encode(#[from] toml::ser::Error),
    /// Pent cannot encode one rule as a TOML table.
    #[error("cannot encode a rule: {0}")]
    EncodeTable(#[from] toml_edit::ser::Error),
    /// The editor of the file cannot parse the text.
    #[error("{0}")]
    Edit(#[from] toml_edit::TomlError),
}

/// A problem in one rule of a file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EntryError {
    /// A field that the kind needs is missing.
    #[error("the field `{field}` is missing")]
    Missing {
        /// The name of the field.
        field: &'static str,
    },
    /// A field does not belong to the kind.
    #[error("the field `{field}` is not permitted in a rule of the kind \"{kind}\"")]
    NotPermitted {
        /// The name of the field.
        field: &'static str,
        /// The kind of the rule.
        kind: Kind,
    },
    /// A path or a domain is not valid.
    #[error(transparent)]
    Value(#[from] RuleError),
    /// The date has no date part, no time part or no offset, it does not
    /// exist, or it is not from 1970 to 9999 in UTC.
    #[error(
        "the date {0} is not a full date and time with an offset from 1970 to 9999, \
         for example 2026-11-22T12:00:00Z"
    )]
    Date(Datetime),
    /// The source is `model`: a test build with a judge wrote the rule,
    /// and pent has no model now.
    #[error(
        "the source \"model\" is from a test build with a model; pent has no model now: \
         delete the rule, or write source = \"human\" if you keep it"
    )]
    ModelSource,
}

/// The version alone. Pent reads it before the strict parse.
#[derive(Debug, Deserialize)]
struct VersionOnly {
    version: Option<u32>,
}

/// The whole file.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileDoc {
    version: u32,
    #[serde(default, rename = "rule", skip_serializing_if = "Vec::is_empty")]
    rules: Vec<Entry>,
}

impl RuleSet {
    /// Parse the text of the rule file of `key`.
    ///
    /// # Errors
    /// Returns an error if the text is not valid TOML, if it has an unknown
    /// version or an unknown field, or if a rule is not valid. The error
    /// names the field or the rule.
    pub fn from_toml(key: RuleKey, text: &str) -> Result<Self, RuleFileError> {
        // The version comes first: a newer file can have fields that this
        // pent does not know.
        let VersionOnly { version } = toml::from_str(text)?;
        if let Some(version) = version.filter(|v| *v != VERSION) {
            return Err(RuleFileError::Version(version));
        }
        let doc: FileDoc = toml::from_str(text)?;
        let rules = doc
            .rules
            .into_iter()
            .enumerate()
            .map(|(i, entry)| {
                entry.into_rule().map_err(|source| RuleFileError::Entry {
                    index: i.saturating_add(1),
                    source,
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { key, rules })
    }

    /// The text of a new rule file, with a header comment. Pent keeps the
    /// order of the rules and drops the fractions of a second.
    ///
    /// # Errors
    /// Returns an error if a date is before 1970 or after 9999, or if a path
    /// is not valid UTF-8.
    pub fn to_toml(&self) -> Result<String, RuleFileError> {
        let doc = FileDoc {
            version: VERSION,
            rules: self
                .rules
                .iter()
                .map(Entry::from_rule)
                .collect::<Result<_, _>>()?,
        };
        Ok(format!("{HEADER}{}", toml::to_string(&doc)?))
    }

    /// The text of the rule file `old` after a change to these rules.
    ///
    /// A rule of `old` that is also in this set keeps its table, with its
    /// comments, its form and its place. A rule of `old` that is not in
    /// this set loses its table and the comment above it. A rule of this set
    /// that is not in `old` gets a new table at the end. The other comments
    /// of the file stay. When the file has equal rules, the first copies in
    /// the file keep their tables, so the order of the rules can change. The
    /// order has no effect on a decision.
    ///
    /// # Errors
    /// Returns an error if `old` is not a valid rule file: pent does not
    /// write over a file that it cannot read. Also returns the errors of
    /// [`RuleSet::to_toml`].
    pub fn update_toml(&self, old: &str) -> Result<String, RuleFileError> {
        let old_rules = Self::from_toml(self.key.clone(), old)?.rules;
        let mut doc: DocumentMut = old.parse()?;

        // Match each old rule with one equal new rule, in order.
        let mut used = vec![false; self.rules.len()];
        let keep: Vec<bool> = old_rules
            .iter()
            .map(|old_rule| {
                let found = self
                    .rules
                    .iter()
                    .zip(used.iter_mut())
                    .find(|(rule, taken)| !**taken && *rule == old_rule);
                found.map(|(_, taken)| *taken = true).is_some()
            })
            .collect();
        let added = self
            .rules
            .iter()
            .zip(&used)
            .filter(|(_, taken)| !**taken)
            .map(|(rule, _)| Entry::from_rule(rule)?.to_table())
            .collect::<Result<Vec<_>, _>>()?;

        let tables = match doc.remove(RULE_TABLE) {
            None => ArrayOfTables::new(),
            Some(Item::ArrayOfTables(mut tables)) => {
                let mut index = 0_usize;
                tables.retain(|_| {
                    let kept = keep.get(index).copied().unwrap_or(false);
                    index = index.saturating_add(1);
                    kept
                });
                tables
            }
            // An inline array (`rule = [...]`) has no tables to keep, so
            // pent writes each kept rule again as a table.
            Some(_) => {
                let mut tables = ArrayOfTables::new();
                for (rule, kept) in old_rules.iter().zip(&keep) {
                    if *kept {
                        tables.push(Entry::from_rule(rule)?.to_table()?);
                    }
                }
                tables
            }
        };
        let mut tables = tables;
        for table in added {
            tables.push(table);
        }
        if !tables.is_empty() {
            doc.insert(RULE_TABLE, Item::ArrayOfTables(tables));
        }
        Ok(doc.to_string())
    }
}

#[cfg(test)]
#[allow(clippy::panic)] // a test that reaches a branch it must not reach fails
mod tests;
