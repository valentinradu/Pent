//! The reader of a rule file: each line of each list, with its place and
//! its rules, and the defaults.

use std::path::Path;

use toml_edit::{DocumentMut, Item, TableLike, Value};

use super::{text, Problem, RuleFileError, VERSION};
use crate::rule::{
    Area, Decision, Defaults, FileKind, OnlyLists, PolicyVerdict, Rule, RulePath, Target,
};

/// The key of the workspace sections.
pub(super) const WORKSPACE: &str = "workspace";

/// The key of the default of an area.
pub(super) const DEFAULT: &str = "default";

/// The key of the `only` list of an area.
pub(super) const ONLY: &str = "only";

/// One line of a list: its place and the rules that it holds. A file line
/// `allow.all` holds two rules: a write and an exec.
#[derive(Debug)]
pub(super) struct Line {
    /// The keys from the top of the file to the list.
    pub(super) keys: Vec<String>,
    /// The place of the value in the list.
    pub(super) index: usize,
    /// The rules of the line.
    pub(super) rules: Vec<Rule>,
}

/// The content of a rule file.
#[derive(Debug, Default)]
pub(super) struct Parsed {
    /// Each line, in the order of the file.
    pub(super) lines: Vec<Line>,
    /// The defaults of the top of the file.
    pub(super) defaults: Defaults,
    /// The `only` lists of the top of the file.
    pub(super) only: OnlyLists,
}

/// The kinds of the rules of the file key `key` on the side `decision`, or
/// `None` for an unknown key.
pub(super) fn file_kinds(decision: Decision, key: &str) -> Option<&'static [FileKind]> {
    Some(match (decision, key) {
        (Decision::Allow, "list") => &[FileKind::List],
        (Decision::Allow, "read") | (Decision::Deny, "read") => &[FileKind::Read],
        (Decision::Allow, "write") | (Decision::Deny, "write") => &[FileKind::Write],
        (Decision::Allow, "exec") | (Decision::Deny, "exec") => &[FileKind::Exec],
        (Decision::Allow, "all") => &[FileKind::Write, FileKind::Exec],
        // A deny of a listing refuses each kind, as each kind lists.
        (Decision::Deny, "all") => &[FileKind::List],
        _ => return None,
    })
}

/// The file key of one rule of the kind `kind` on the side `decision`.
pub(super) const fn file_key(decision: Decision, kind: FileKind) -> &'static str {
    match (decision, kind) {
        (Decision::Allow, FileKind::List) => "list",
        (Decision::Deny, FileKind::List) => "all",
        (_, FileKind::Read) => "read",
        (_, FileKind::Write) => "write",
        (_, FileKind::Exec) => "exec",
    }
}

/// The text of a place: the keys with dots, a key with a `/` or a `~` in
/// quotes, and the index of a value.
pub(super) fn place(keys: &[String], index: Option<usize>) -> String {
    let mut text = keys
        .iter()
        .map(|k| {
            if k.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                k.clone()
            } else {
                format!("{k:?}")
            }
        })
        .collect::<Vec<_>>()
        .join(".");
    if let Some(i) = index {
        text.push_str(&format!("[{i}]"));
    }
    text
}

/// The error `problem` at the place `keys` (and `index`).
pub(super) fn at(keys: &[String], index: Option<usize>, problem: Problem) -> RuleFileError {
    RuleFileError::Entry {
        place: place(keys, index),
        problem,
    }
}

/// `keys` with `key` at the end.
pub(super) fn with(keys: &[String], key: &str) -> Vec<String> {
    let mut keys = keys.to_vec();
    keys.push(key.to_string());
    keys
}

/// Check the version of `doc`. The version comes first, so a file of
/// another version gives the version error and not an unknown key.
///
/// # Errors
/// Returns the version error, or an error for a version of another type.
pub(super) fn check_version(doc: &DocumentMut) -> Result<(), RuleFileError> {
    match doc.as_table().get("version").map(Item::as_integer) {
        None => Err(RuleFileError::NoVersion),
        Some(Some(VERSION)) => Ok(()),
        Some(Some(other)) => Err(RuleFileError::Version(other)),
        Some(None) => Err(at(&["version".into()], None, Problem::NotA("an integer"))),
    }
}

/// Read the lines and the defaults of `doc`.
///
/// # Errors
/// Returns the first problem of the file, with its place.
pub(super) fn parse(doc: &DocumentMut, home: Option<&Path>) -> Result<Parsed, RuleFileError> {
    check_version(doc)?;
    body(doc.as_table(), &[], home)
}

/// Read a body of areas and workspace sections: the top of a rule file, or
/// one section of the global policy at `prefix`. The top of a file also
/// holds its `version`.
///
/// # Errors
/// Returns the first problem of the body, with its place.
pub(super) fn body(
    table: &dyn TableLike,
    prefix: &[String],
    home: Option<&Path>,
) -> Result<Parsed, RuleFileError> {
    let mut parsed = Parsed::default();
    for (key, item) in table.iter() {
        let keys = with(prefix, key);
        match key {
            "version" if prefix.is_empty() => {}
            WORKSPACE => workspaces(item, &keys, home, &mut parsed)?,
            _ => {
                let area =
                    Area::from_name(key).ok_or_else(|| at(&keys, None, Problem::UnknownKey))?;
                area_lines(area, item, &keys, None, home, &mut parsed)?;
            }
        }
    }
    Ok(parsed)
}

/// Read the workspace sections at `keys`: `[workspace."PATH".AREA]`.
fn workspaces(
    item: &Item,
    keys: &[String],
    home: Option<&Path>,
    parsed: &mut Parsed,
) -> Result<(), RuleFileError> {
    let table = item
        .as_table_like()
        .ok_or_else(|| at(keys, None, Problem::NotA("a table")))?;
    for (path, item) in table.iter() {
        let keys = with(keys, path);
        let workspace = text::rule_path(path, home).map_err(|p| at(&keys, None, p))?;
        let areas = item
            .as_table_like()
            .ok_or_else(|| at(&keys, None, Problem::NotA("a table")))?;
        for (name, item) in areas.iter() {
            let keys = with(&keys, name);
            let area = Area::from_name(name).ok_or_else(|| at(&keys, None, Problem::UnknownKey))?;
            area_lines(area, item, &keys, Some(&workspace), home, parsed)?;
        }
    }
    Ok(())
}

/// Read the table of one area at `keys`. `workspace` is the workspace of a
/// workspace section, which has no default.
fn area_lines(
    area: Area,
    item: &Item,
    keys: &[String],
    workspace: Option<&RulePath>,
    home: Option<&Path>,
    parsed: &mut Parsed,
) -> Result<(), RuleFileError> {
    let table = item
        .as_table_like()
        .ok_or_else(|| at(keys, None, Problem::NotA("a table")))?;
    for (key, item) in table.iter() {
        let keys = with(keys, key);
        let decision = match key {
            DEFAULT | ONLY if workspace.is_some() => {
                return Err(at(&keys, None, Problem::Nested));
            }
            ONLY if OnlyLists::AREAS.contains(&area) => {
                let side = Side {
                    area,
                    decision: Decision::Allow,
                    workspace: None,
                    home,
                };
                let mut lines = Parsed::default();
                side.list(item, &keys, &[], &mut lines)?;
                let targets = lines
                    .lines
                    .into_iter()
                    .flat_map(|l| l.rules)
                    .map(|r| r.target)
                    .collect();
                parsed.only.set(area, Some(targets));
                continue;
            }
            DEFAULT => {
                let verdict = item
                    .as_str()
                    .ok_or_else(|| at(&keys, None, Problem::NotA("a string")))?;
                let verdict = PolicyVerdict::from_name(verdict)
                    .ok_or_else(|| at(&keys, None, Problem::BadDefault))?;
                parsed.defaults.set(area, Some(verdict));
                continue;
            }
            "allow" => Decision::Allow,
            "deny" => Decision::Deny,
            _ => return Err(at(&keys, None, Problem::UnknownKey)),
        };
        let side = Side {
            area,
            decision,
            workspace,
            home,
        };
        if area == Area::Files {
            let kinds = item
                .as_table_like()
                .ok_or_else(|| at(&keys, None, Problem::NotA("a table of kinds")))?;
            for (kind, list) in kinds.iter() {
                let keys = with(&keys, kind);
                let kinds = file_kinds(decision, kind)
                    .ok_or_else(|| at(&keys, None, Problem::UnknownKey))?;
                side.list(list, &keys, kinds, parsed)?;
            }
        } else {
            side.list(item, &keys, &[], parsed)?;
        }
    }
    Ok(())
}

/// One side (allow or deny) of one area.
struct Side<'a> {
    area: Area,
    decision: Decision,
    workspace: Option<&'a RulePath>,
    home: Option<&'a Path>,
}

impl Side<'_> {
    /// Read the list `item` at `keys`. `kinds` are the file kinds of each
    /// line of a file list.
    fn list(
        &self,
        item: &Item,
        keys: &[String],
        kinds: &[FileKind],
        parsed: &mut Parsed,
    ) -> Result<(), RuleFileError> {
        let array = item
            .as_array()
            .ok_or_else(|| at(keys, None, Problem::NotA("a list")))?;
        for (index, value) in array.iter().enumerate() {
            let targets = self
                .targets(value, kinds)
                .map_err(|p| at(keys, Some(index), p))?;
            let rules = targets
                .into_iter()
                .map(|target| Rule {
                    target,
                    decision: self.decision,
                    workspace: self.workspace.cloned(),
                })
                .collect();
            parsed.lines.push(Line {
                keys: keys.to_vec(),
                index,
                rules,
            });
        }
        Ok(())
    }

    /// The targets of one value.
    fn targets(&self, value: &Value, kinds: &[FileKind]) -> Result<Vec<Target>, Problem> {
        if self.area == Area::Localhost {
            let number = value.as_integer().ok_or(Problem::NotA("a port number"))?;
            return Ok(vec![Target::Localhost(text::port(number)?)]);
        }
        let value = value.as_str().ok_or(Problem::NotA("a string"))?;
        Ok(match self.area {
            Area::Files => {
                let width = text::path_width(value, self.home)?;
                kinds
                    .iter()
                    .map(|kind| Target::File {
                        kind: *kind,
                        width: width.clone(),
                    })
                    .collect()
            }
            Area::Network => vec![Target::Domain(text::domain(value)?)],
            Area::Sockets => vec![Target::UnixSocket(text::socket(value, self.home)?)],
            Area::Localhost => Vec::new(),
        })
    }
}
