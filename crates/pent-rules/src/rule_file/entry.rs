//! One `[[rule]]` table of a rule file: its kind, its fields, and the
//! checks that make a rule of it.

use std::fmt;
use std::num::NonZeroU16;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use toml::value::Datetime;

use super::date::{from_datetime, to_datetime};
use super::{EntryError, RuleFileError};
use crate::rule::{
    Decision, DomainWidth, FileKind, PathWidth, Rule, RuleError, RulePath, Source, Target,
};

/// The kind of a rule in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// A file rule of the kind [`FileKind::List`].
    List,
    /// A file rule of the kind [`FileKind::Read`].
    Read,
    /// A file rule of the kind [`FileKind::Write`].
    Write,
    /// A file rule of the kind [`FileKind::Exec`].
    Exec,
    /// A [`Target::Domain`] rule.
    Domain,
    /// A [`Target::UnixSocket`] rule.
    UnixSocket,
    /// A [`Target::Localhost`] rule.
    Localhost,
}

/// The group of a kind: the shape of its target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Group {
    File(FileKind),
    Domain,
    UnixSocket,
    Localhost,
}

impl Kind {
    /// The kind of a rule with this target.
    pub(super) const fn of_target(target: &Target) -> Self {
        match target {
            Target::File { kind, .. } => match kind {
                FileKind::List => Self::List,
                FileKind::Read => Self::Read,
                FileKind::Write => Self::Write,
                FileKind::Exec => Self::Exec,
            },
            Target::Domain(_) => Self::Domain,
            Target::UnixSocket(_) => Self::UnixSocket,
            Target::Localhost(_) => Self::Localhost,
        }
    }

    /// The group of this kind.
    pub(super) const fn group(self) -> Group {
        match self {
            Self::List => Group::File(FileKind::List),
            Self::Read => Group::File(FileKind::Read),
            Self::Write => Group::File(FileKind::Write),
            Self::Exec => Group::File(FileKind::Exec),
            Self::Domain => Group::Domain,
            Self::UnixSocket => Group::UnixSocket,
            Self::Localhost => Group::Localhost,
        }
    }

    /// The name in the file.
    const fn name(self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Read => "read",
            Self::Write => "write",
            Self::Exec => "exec",
            Self::Domain => "domain",
            Self::UnixSocket => "unix-socket",
            Self::Localhost => "localhost",
        }
    }

    /// The fields that a rule of this kind has, other than `kind`,
    /// `decision`, `source` and `created`.
    const fn fields(self) -> &'static [&'static str] {
        match self.group() {
            Group::File(_) => &["width", "path"],
            Group::Domain => &["domain"],
            Group::UnixSocket => &["path"],
            Group::Localhost => &["port"],
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The width of a file rule in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Width {
    Exact,
    Subtree,
}

/// The source of a rule as the file writes it. `model` is only here to
/// give a clear error: test builds with a judge (2026-11) wrote it, and
/// pent has no model now.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum FileSource {
    Human,
    Agent,
    Model,
}

impl From<Source> for FileSource {
    fn from(source: Source) -> Self {
        match source {
            Source::Human => Self::Human,
            Source::Agent => Self::Agent,
        }
    }
}

/// One `[[rule]]` table.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    kind: Kind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    width: Option<Width>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    port: Option<NonZeroU16>,
    decision: Decision,
    source: FileSource,
    created: Datetime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    workspace: Option<PathBuf>,
}

impl Entry {
    /// Make the entry of `rule`.
    pub(super) fn from_rule(rule: &Rule) -> Result<Self, RuleFileError> {
        let mut entry = Self {
            kind: Kind::of_target(&rule.target),
            width: None,
            path: None,
            domain: None,
            port: None,
            decision: rule.decision,
            source: rule.source.into(),
            created: to_datetime(rule.created)?,
            workspace: rule.workspace.as_ref().map(|w| w.as_path().to_path_buf()),
        };
        match &rule.target {
            Target::File { width, .. } => {
                let (width, path) = match width {
                    PathWidth::Exact(p) => (Width::Exact, p),
                    PathWidth::Subtree(p) => (Width::Subtree, p),
                };
                entry.width = Some(width);
                entry.path = Some(path.as_path().to_path_buf());
            }
            Target::Domain(width) => entry.domain = Some(width.to_string()),
            Target::UnixSocket(p) => entry.path = Some(p.as_path().to_path_buf()),
            Target::Localhost(port) => entry.port = Some(*port),
        }
        Ok(entry)
    }

    /// Check the entry and make its rule.
    pub(super) fn into_rule(self) -> Result<Rule, EntryError> {
        let kind = self.kind;
        let present = [
            ("width", self.width.is_some()),
            ("path", self.path.is_some()),
            ("domain", self.domain.is_some()),
            ("port", self.port.is_some()),
        ];
        if let Some((field, _)) = present
            .iter()
            .find(|(field, here)| *here && !kind.fields().contains(field))
        {
            return Err(EntryError::NotPermitted { field, kind });
        }
        let source = match self.source {
            FileSource::Human => Source::Human,
            FileSource::Agent => Source::Agent,
            FileSource::Model => return Err(EntryError::ModelSource),
        };
        let missing = |field| EntryError::Missing { field };
        let target = match kind.group() {
            Group::File(file_kind) => {
                let path = RulePath::new(self.path.ok_or_else(|| missing("path"))?)?;
                let width = match self.width.ok_or_else(|| missing("width"))? {
                    Width::Exact => PathWidth::Exact(path),
                    Width::Subtree => PathWidth::Subtree(path),
                };
                Target::File {
                    kind: file_kind,
                    width,
                }
            }
            Group::Domain => Target::Domain(
                self.domain
                    .ok_or_else(|| missing("domain"))?
                    .parse::<DomainWidth>()
                    .map_err(RuleError::from)?,
            ),
            Group::UnixSocket => {
                Target::UnixSocket(RulePath::new(self.path.ok_or_else(|| missing("path"))?)?)
            }
            Group::Localhost => Target::Localhost(self.port.ok_or_else(|| missing("port"))?),
        };
        Ok(Rule {
            target,
            decision: self.decision,
            source,
            created: from_datetime(&self.created).ok_or(EntryError::Date(self.created))?,
            workspace: self.workspace.map(RulePath::new).transpose()?,
        })
    }

    /// The entry as a TOML table for `[[rule]]`.
    pub(super) fn to_table(&self) -> Result<toml_edit::Table, RuleFileError> {
        let doc = toml_edit::ser::to_document(self)?;
        let mut table = doc.as_table().clone();
        table.set_implicit(false);
        table.decor_mut().set_prefix("\n");
        Ok(table)
    }
}
