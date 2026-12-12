//! The global policy: `~/.config/pent/policy.toml`. Only the user writes
//! it; pent only reads it.
//!
//! ```toml
//! version = 2
//!
//! # For each program.
//! [default.files]
//! deny.all = ["~/.aws/**"]
//!
//! [default.network]
//! default = "ask"
//!
//! # For one program: the key of `pent run`.
//! [program.cargo.network]
//! allow = ["*.crates.io"]
//! ```
//!
//! Each section holds the areas of a rule file, with the same keys.

use std::collections::BTreeMap;
use std::path::Path;

use toml_edit::DocumentMut;

use super::read::{at, body, check_version, with, Parsed};
use super::{Problem, RuleFileError};
use crate::rule::{Defaults, OnlyLists, Rule, RuleKey, RuleSet};

/// The section for each program.
const DEFAULT: &str = "default";
/// The table of the sections for one program.
const PROGRAM: &str = "program";

/// The rules, the defaults and the `only` lists of one section.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolicyBody {
    /// The rules.
    pub rules: Vec<Rule>,
    /// The default of each area.
    pub defaults: Defaults,
    /// The `only` lists.
    pub only: OnlyLists,
}

impl From<Parsed> for PolicyBody {
    fn from(parsed: Parsed) -> Self {
        Self {
            rules: parsed.lines.into_iter().flat_map(|l| l.rules).collect(),
            defaults: parsed.defaults,
            only: parsed.only,
        }
    }
}

impl PolicyBody {
    /// The body as a rule set of `key`.
    #[must_use]
    pub fn into_set(self, key: RuleKey) -> RuleSet {
        RuleSet {
            key,
            rules: self.rules,
            defaults: self.defaults,
            only: self.only,
        }
    }
}

/// The global policy.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GlobalPolicy {
    /// The section `[default]`, for each program.
    pub default: PolicyBody,
    /// The sections `[program.KEY]`.
    pub programs: BTreeMap<RuleKey, PolicyBody>,
}

impl GlobalPolicy {
    /// Parse the text of the global policy. `home` expands a `~`.
    ///
    /// # Errors
    /// Returns an error if the text is not valid TOML, if it has no
    /// version or another version, or if a key or a value is not valid. The
    /// error names the place.
    pub fn from_toml(text: &str, home: Option<&Path>) -> Result<Self, RuleFileError> {
        let doc: DocumentMut = text.parse()?;
        check_version(&doc)?;
        let mut policy = Self::default();
        for (key, item) in doc.as_table().iter() {
            let keys = vec![key.to_string()];
            let table = || {
                item.as_table_like()
                    .ok_or_else(|| at(&keys, None, Problem::NotA("a table")))
            };
            match key {
                "version" => {}
                DEFAULT => policy.default = body(table()?, &keys, home)?.into(),
                PROGRAM => {
                    for (name, item) in table()?.iter() {
                        let keys = with(&keys, name);
                        let program: RuleKey = name
                            .parse()
                            .map_err(|e| at(&keys, None, Problem::Value(e)))?;
                        let section = item
                            .as_table_like()
                            .ok_or_else(|| at(&keys, None, Problem::NotA("a table")))?;
                        policy
                            .programs
                            .insert(program, body(section, &keys, home)?.into());
                    }
                }
                _ => return Err(at(&keys, None, Problem::UnknownKey)),
            }
        }
        Ok(policy)
    }
}
