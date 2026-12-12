//! The writer of a rule file: an update that keeps each comment and the
//! form of each line that stays.

use std::path::Path;
use std::time::SystemTime;

use toml_edit::{Array, DocumentMut, InlineTable, Item, Table, Value};

use super::read::{file_key, place, Parsed, DEFAULT, ONLY, WORKSPACE};
use super::{format_date, text, Problem, RuleFileError};
use crate::rule::{Area, OnlyLists, Rule, RuleSet, Target};

/// The indent of a line in a list.
const INDENT: &str = "    ";

/// The style of a new table.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Style {
    /// `[files]`.
    Header,
    /// No header of its own: `[workspace."~/p".files]` holds it.
    Implicit,
    /// A dotted key: `allow.read = [...]`.
    Dotted,
}

/// Change `doc` (with the content `parsed`) so that it holds the rules and
/// the defaults of `set`.
///
/// # Errors
/// Returns an error when pent cannot write a rule as text, or when a key
/// that pent must add has another type in the file.
pub(super) fn update(
    set: &RuleSet,
    doc: &mut DocumentMut,
    parsed: Parsed,
    home: Option<&Path>,
    now: SystemTime,
) -> Result<(), RuleFileError> {
    // Match each line of the file with equal rules of the set. A line
    // stays only when the set holds each of its rules.
    let mut taken = vec![false; set.rules.len()];
    let mut gone = Vec::new();
    for line in parsed.lines {
        let mut found = Vec::new();
        for rule in &line.rules {
            let free = set.rules.iter().enumerate().find(|(i, r)| {
                *r == rule && !taken.get(*i).copied().unwrap_or(true) && !found.contains(i)
            });
            match free {
                Some((i, _)) => found.push(i),
                None => break,
            }
        }
        if found.len() == line.rules.len() {
            for i in found {
                if let Some(t) = taken.get_mut(i) {
                    *t = true;
                }
            }
        } else {
            gone.push((line.keys, line.index));
        }
    }
    // Remove from the end of each list, so each index stays true.
    gone.sort();
    for (keys, index) in gone.iter().rev() {
        if let Some(array) = array_at(doc.as_item_mut(), keys) {
            array.remove(*index);
        }
    }
    for (keys, _) in &gone {
        prune(doc.as_item_mut(), keys);
    }

    let date = format_date(now)
        .and_then(|d| d.get(..10).map(str::to_string))
        .map_or_else(|| "# added".to_string(), |d| format!("# added {d}"));
    for (rule, _) in set.rules.iter().zip(&taken).filter(|(_, t)| !**t) {
        let (keys, value) = line_of(rule, doc, home)?;
        let array = ensure_array(doc.as_item_mut(), &keys)?;
        push_line(array, value, &date);
    }

    only_lists(set, doc, &parsed.only, home)?;
    for area in Area::ALL {
        let want = set.defaults.get(area);
        if want == parsed.defaults.get(area) {
            continue;
        }
        let keys = vec![area.name().to_string()];
        match want {
            Some(verdict) => {
                let table = child(doc.as_item_mut(), area.name(), Style::Header)
                    .and_then(|t| t.as_table_like_mut().ok_or(Problem::Conflict))
                    .map_err(|p| err(&keys, p))?;
                table.insert(DEFAULT, toml_edit::value(verdict.name()));
            }
            None => {
                if let Some(table) = doc
                    .as_item_mut()
                    .get_mut(area.name())
                    .and_then(Item::as_table_like_mut)
                {
                    table.remove(DEFAULT);
                }
                prune(doc.as_item_mut(), &keys);
            }
        }
    }
    Ok(())
}

/// Write each `only` list of `set` that differs from the file. A list that
/// changes gets a new form; pentd never changes one, only a user does.
fn only_lists(
    set: &RuleSet,
    doc: &mut DocumentMut,
    old: &OnlyLists,
    home: Option<&Path>,
) -> Result<(), RuleFileError> {
    for area in OnlyLists::AREAS {
        let want = set.only.get(area);
        if want == old.get(area) {
            continue;
        }
        let keys = vec![area.name().to_string(), ONLY.to_string()];
        match want {
            Some(targets) => {
                let mut array = Array::new();
                for target in targets {
                    let rule = Rule {
                        target: target.clone(),
                        decision: crate::rule::Decision::Allow,
                        workspace: None,
                    };
                    let (_, value) = line_of(&rule, doc, home)?;
                    array.push(value);
                }
                let table = child(doc.as_item_mut(), area.name(), Style::Header)
                    .and_then(|t| t.as_table_like_mut().ok_or(Problem::Conflict))
                    .map_err(|p| err(&keys, p))?;
                table.insert(ONLY, Item::Value(Value::Array(array)));
            }
            None => {
                if let Some(table) = doc
                    .as_item_mut()
                    .get_mut(area.name())
                    .and_then(Item::as_table_like_mut)
                {
                    table.remove(ONLY);
                }
                prune(doc.as_item_mut(), &keys[..1]);
            }
        }
    }
    Ok(())
}

/// The error `problem` at `keys`.
fn err(keys: &[String], problem: Problem) -> RuleFileError {
    RuleFileError::Entry {
        place: place(keys, None),
        problem,
    }
}

/// The keys of the list for `rule`, and its value. A workspace keeps the
/// key that the file has for it already, also when the file writes it in
/// another form.
fn line_of(
    rule: &Rule,
    doc: &DocumentMut,
    home: Option<&Path>,
) -> Result<(Vec<String>, Value), RuleFileError> {
    let fail = |p| err(&[rule.target.to_string()], p);
    let mut keys = Vec::new();
    if let Some(workspace) = &rule.workspace {
        let existing = doc
            .get(WORKSPACE)
            .and_then(Item::as_table_like)
            .and_then(|t| {
                t.iter()
                    .map(|(k, _)| k)
                    .find(|k| text::rule_path(k, home).ok().as_ref() == Some(workspace))
                    .map(str::to_string)
            });
        let key = match existing {
            Some(key) => key,
            None => text::show_path(workspace, home).map_err(fail)?,
        };
        keys.push(WORKSPACE.to_string());
        keys.push(key);
    }
    keys.push(rule.target.area().name().to_string());
    keys.push(rule.decision.name().to_string());
    let value = match &rule.target {
        Target::File { kind, width } => {
            keys.push(file_key(rule.decision, *kind).to_string());
            Value::from(text::show_width(width, home).map_err(fail)?)
        }
        Target::Domain(width) => Value::from(width.to_string()),
        Target::UnixSocket(path) => Value::from(text::show_path(path, home).map_err(fail)?),
        Target::Localhost(port) => Value::from(i64::from(port.get())),
    };
    Ok((keys, value))
}

/// The style of the table at depth `depth` of the keys of a line.
fn style(keys: &[String], depth: usize) -> Style {
    let in_workspace = keys.first().is_some_and(|k| k == WORKSPACE);
    // The keys: [workspace, PATH,] AREA, SIDE[, KIND].
    let area_depth = if in_workspace { 2 } else { 0 };
    match depth {
        d if d < area_depth => Style::Implicit,
        d if d == area_depth => Style::Header,
        _ => Style::Dotted,
    }
}

/// The child table `key` of `item`, made with `style` when it is missing.
fn child<'a>(item: &'a mut Item, key: &str, style: Style) -> Result<&'a mut Item, Problem> {
    let inline = item.is_inline_table();
    let table = item.as_table_like_mut().ok_or(Problem::Conflict)?;
    if table.get(key).is_none() {
        let new = if inline {
            let mut t = InlineTable::new();
            t.set_dotted(style == Style::Dotted);
            Item::Value(Value::InlineTable(t))
        } else {
            let mut t = Table::new();
            t.set_implicit(style == Style::Implicit);
            t.set_dotted(style == Style::Dotted);
            Item::Table(t)
        };
        table.insert(key, new);
    }
    table.get_mut(key).ok_or(Problem::Conflict)
}

/// The list at `keys`, made with its tables when it is missing.
fn ensure_array<'a>(root: &'a mut Item, keys: &[String]) -> Result<&'a mut Array, RuleFileError> {
    let Some((last, parents)) = keys.split_last() else {
        return Err(err(keys, Problem::Conflict));
    };
    let mut item = root;
    for (depth, key) in parents.iter().enumerate() {
        item = child(item, key, style(keys, depth)).map_err(|p| err(keys, p))?;
    }
    let table = item
        .as_table_like_mut()
        .ok_or_else(|| err(keys, Problem::Conflict))?;
    if table.get(last).is_none() {
        table.insert(last, Item::Value(Value::Array(Array::new())));
    }
    table
        .get_mut(last)
        .and_then(Item::as_array_mut)
        .ok_or_else(|| err(keys, Problem::Conflict))
}

/// The list at `keys`, if it exists.
fn array_at<'a>(root: &'a mut Item, keys: &[String]) -> Option<&'a mut Array> {
    let mut item = root;
    for key in keys {
        item = item.as_table_like_mut()?.get_mut(key)?;
    }
    item.as_array_mut()
}

/// Add `value` to `array` on a line of its own, below the comment `date`.
/// Each other value of the list gets a line of its own too, with its
/// comments.
fn push_line(array: &mut Array, mut value: Value, date: &str) {
    for old in array.iter_mut() {
        let prefix = old
            .decor()
            .prefix()
            .and_then(|p| p.as_str())
            .unwrap_or_default();
        if !prefix.contains('\n') {
            old.decor_mut().set_prefix(format!("\n{INDENT}"));
        }
    }
    value
        .decor_mut()
        .set_prefix(format!("\n{INDENT}{date}\n{INDENT}"));
    value.decor_mut().set_suffix("");
    array.push_formatted(value);
    array.set_trailing_comma(true);
    array.set_trailing("\n");
}

/// Remove the list at `keys` when it is empty, and then each table above it
/// that is empty and holds no comment of its own.
fn prune(item: &mut Item, keys: &[String]) {
    let Some((first, rest)) = keys.split_first() else {
        return;
    };
    let Some(table) = item.as_table_like_mut() else {
        return;
    };
    let remove = match table.get_mut(first) {
        None => false,
        Some(child) => {
            prune(child, rest);
            removable(child)
        }
    };
    if remove {
        table.remove(first);
    }
}

/// Return true if `item` is an empty list or an empty table with no
/// comment.
fn removable(item: &Item) -> bool {
    match item {
        Item::Value(Value::Array(a)) => a.is_empty(),
        Item::Value(Value::InlineTable(t)) => t.is_empty(),
        Item::Table(t) => {
            let comment = t
                .decor()
                .prefix()
                .and_then(|p| p.as_str())
                .is_some_and(|p| p.contains('#'));
            t.is_empty() && !comment
        }
        _ => false,
    }
}
