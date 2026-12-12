//! The rule file: the TOML form of a [`RuleSet`], version 2.
//!
//! Pent keeps one file for each key, `~/.local/state/pent/rules/<key>.toml`.
//! A user can read and edit it:
//!
//! ```toml
//! version = 2
//!
//! [files]
//! default     = "ask"
//! allow.read  = ["~/.cargo/registry/**"]
//! allow.write = ["~/projects/pent/**"]
//! deny.write  = ["~/projects/pent/Cargo.lock"]
//! deny.all    = ["~/.aws/**"]
//!
//! [network]
//! allow = ["*.crates.io", "github.com"]
//! deny  = ["*.doubleclick.net"]
//!
//! [localhost]
//! allow = [5432]
//!
//! [sockets]
//! allow = ["/run/user/1000/bus"]
//!
//! [workspace."~/projects/pent".network]
//! allow = ["static.rust-lang.org"]
//! ```
//!
//! - **The areas** are `files`, `network`, `localhost` and `sockets`. Each
//!   area can have a `default`: `allow`, `ask` or `deny`, for an access that
//!   no line names. Only the top of the file has defaults.
//! - **A file line** names a path, or a subtree with `/**` at the end. `~`
//!   is the home directory. The kinds of `allow` are `list`, `read`,
//!   `write`, `exec` and `all`; a write includes a read, and `all` is a
//!   write and an exec. The kinds of `deny` are `read`, `write`, `exec` and
//!   `all`; a deny of a read also refuses a write and an exec, because they
//!   read the file.
//! - **An `only` list** of `network`, `localhost` or `sockets` is a filter:
//!   an access of the area outside the list is a deny. It allows nothing
//!   by itself. Only the top of the file has `only` lists.
//! - **A deny wins** over an allow, also over an allow inside its width.
//! - **A workspace section** holds lines that apply only to a run in that
//!   workspace (`remember here`).
//!
//! The parser is strict: an unknown key, a value of the wrong type and a
//! path that is not absolute are errors that name the place. An update
//! keeps the comments and the form of each line that stays, and pent writes
//! a comment with the date above each line that it adds.

use std::path::Path;
use std::time::SystemTime;

use toml_edit::DocumentMut;

use crate::rule::{RuleError, RuleKey, RuleSet};

mod date;
mod global;
mod project;
mod read;
mod text;
mod write;

pub use date::format_date;
pub use global::{GlobalPolicy, PolicyBody};
pub use project::{project_policy, PROJECT_FILE};

/// The version of the format that this code reads and writes.
const VERSION: i64 = 2;

/// The text at the start of each new file that pent writes.
const HEADER: &str = "\
# The rules of pent for one program. Pent adds each answer that you keep.
# You can edit this file, and pent keeps your comments.
# Remove a line and pent asks again.

";

/// An error in a rule file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleFileError {
    /// The file is not valid TOML.
    #[error("{0}")]
    Syntax(#[from] toml_edit::TomlError),
    /// The file has no version.
    #[error("the file has no `version`; this pent reads version {VERSION}")]
    NoVersion,
    /// The file has a version that this pent does not read. Pent checks
    /// the version before the other keys.
    #[error("the version {0} is not known; this pent reads version {VERSION}")]
    Version(i64),
    /// One value or key is not valid.
    #[error("{place}: {problem}")]
    Entry {
        /// The place in the file, as `files.allow.read[2]`.
        place: String,
        /// The problem.
        problem: Problem,
    },
}

/// A problem at one place of a rule file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Problem {
    /// The key is not known at this place.
    #[error("an unknown key")]
    UnknownKey,
    /// The value has the wrong type.
    #[error("not {0}")]
    NotA(&'static str),
    /// A default is not `allow`, `ask` or `deny`.
    #[error("a default is \"allow\", \"ask\" or \"deny\"")]
    BadDefault,
    /// A workspace section has a default or an `only` list.
    #[error("a default or an only list is only at the top of the file, not in a workspace")]
    Nested,
    /// A path, a domain or a key is not valid.
    #[error(transparent)]
    Value(#[from] RuleError),
    /// A path starts with `~`, and pent does not know the home directory.
    #[error("the path starts with ~, and pent does not know the home directory")]
    NoHome,
    /// A socket ends with `/**`, or an exact path would end with `/**`.
    #[error("only a file line can end with /** (a subtree)")]
    Pattern,
    /// A port is not from 1 to 65535.
    #[error("the port {0} is not from 1 to 65535")]
    Port(i64),
    /// A path is not UTF-8, so a TOML string cannot hold it.
    #[error("the path is not UTF-8, so the file cannot hold it")]
    NotUtf8,
    /// A project file has a key that allows: an `allow` list or a default
    /// of `allow`.
    #[error("a project file cannot allow; it can only deny, ask or filter with only")]
    ProjectAllows,
    /// A table holds a value where pent must add a table, or the reverse.
    #[error("pent cannot add a line here: the key has another type")]
    Conflict,
}

impl RuleSet {
    /// Parse the text of the rule file of `key`. `home` expands a `~`.
    ///
    /// # Errors
    /// Returns an error if the text is not valid TOML, if it has no
    /// version or another version, or if a key or a value is not valid. The
    /// error names the place.
    pub fn from_toml(key: RuleKey, text: &str, home: Option<&Path>) -> Result<Self, RuleFileError> {
        let doc: DocumentMut = text.parse()?;
        let parsed = read::parse(&doc, home)?;
        let mut set = Self::new(key);
        set.defaults = parsed.defaults;
        set.only = parsed.only;
        set.rules = parsed.lines.into_iter().flat_map(|l| l.rules).collect();
        Ok(set)
    }

    /// The text of a new rule file, with a header comment. A path below
    /// `home` gets `~`, and each line gets a comment with the date of
    /// `now`.
    ///
    /// # Errors
    /// Returns an error if a path is not UTF-8, or if an exact path ends
    /// with `/**`.
    pub fn to_toml(&self, home: Option<&Path>, now: SystemTime) -> Result<String, RuleFileError> {
        self.update_toml(&format!("{HEADER}version = {VERSION}\n"), home, now)
    }

    /// The text of the rule file `old` after a change to these rules.
    ///
    /// A line of `old` whose rules are all in this set stays, with its
    /// comments and its form. Another line goes, with the comment above
    /// it. A rule of this set that no line of `old` holds gets a new line,
    /// with a comment that gives the date of `now`. The other comments of
    /// the file stay. A default that changed gets its new value.
    ///
    /// # Errors
    /// Returns an error if `old` is not a valid rule file: pent does not
    /// write over a file that it cannot read. Also returns the errors of
    /// [`RuleSet::to_toml`].
    pub fn update_toml(
        &self,
        old: &str,
        home: Option<&Path>,
        now: SystemTime,
    ) -> Result<String, RuleFileError> {
        let mut doc: DocumentMut = old.parse()?;
        let parsed = read::parse(&doc, home)?;
        write::update(self, &mut doc, parsed, home, now)?;
        Ok(doc.to_string())
    }
}

#[cfg(test)]
#[allow(clippy::panic)] // a test that reaches a branch it must not reach fails
mod tests;
