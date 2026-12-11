//! The view of `pent monitor`: it draws a [`Model`] into a frame.
//!
//! Each text that a program chose (a path, a name, a command line) goes
//! through [`safe`], so it cannot hold a control sequence for the terminal.

use pent_rules::{safe, Class, Decision, Question, Scope};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph, Tabs, Wrap};
use ratatui::Frame;

use super::model::{KindFilter, Model, Row, Tab};
use crate::commands::answer::{context_lines, time_text, why_text};
use crate::commands::rules::{count_text, rule_text};

/// The style of a warning.
const WARN: Style = Style::new().fg(Color::Red).add_modifier(Modifier::BOLD);

/// The style of the selected line.
const SELECTED: Style = Style::new().add_modifier(Modifier::REVERSED);

/// The style of a title of a group.
const GROUP: Style = Style::new().add_modifier(Modifier::BOLD);

/// Draw `model` into `frame`.
pub(crate) fn draw(frame: &mut Frame<'_>, model: &Model) {
    let [top, body, status, help] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(frame.area());
    draw_tabs(frame, top, model);
    match model.tab() {
        Tab::Questions => draw_questions(frame, body, model),
        Tab::Events => draw_events(frame, body, model),
        Tab::Rules => draw_rules(frame, body, model),
    }
    let text = model.status().unwrap_or_default();
    frame.render_widget(Paragraph::new(text.to_string()), status);
    let keys = match model.tab() {
        Tab::Questions => {
            "a allow  d deny  A/D group  ←→ width  s scope  enter details  ↑↓ select  tab next  q quit"
        }
        Tab::Events => "f session  r refusals  tab next  q quit",
        Tab::Rules => "↑↓ key  tab next  q quit",
    };
    frame.render_widget(
        Paragraph::new(keys).style(Style::new().add_modifier(Modifier::DIM)),
        help,
    );
}

/// The line of the tabs.
fn draw_tabs(frame: &mut Frame<'_>, area: Rect, model: &Model) {
    let titles = Tab::ALL.iter().map(|tab| match tab {
        Tab::Questions => format!("Questions ({})", model.open()),
        Tab::Events => "Events".to_string(),
        Tab::Rules => "Rules".to_string(),
    });
    let selected = Tab::ALL.iter().position(|t| *t == model.tab()).unwrap_or(0);
    frame.render_widget(
        Tabs::new(titles).select(selected).highlight_style(SELECTED),
        area,
    );
}

/// The questions tab: the list, then the details of the selected question.
fn draw_questions(frame: &mut Frame<'_>, area: Rect, model: &Model) {
    let details = detail_lines(model);
    let height = u16::try_from(details.len())
        .unwrap_or(u16::MAX)
        .saturating_add(2);
    let [list, detail] =
        Layout::vertical([Constraint::Min(3), Constraint::Length(height)]).areas(area);
    let selected = model.selected().map(|q| q.id);
    let mut lines = Vec::new();
    let mut selected_line = 0_usize;
    for (key, rows) in model.by_key() {
        lines.push(Line::styled(key.to_string(), GROUP));
        for row in rows {
            let (question, in_group) = match row {
                Row::Group(group) => {
                    lines.push(Line::styled(
                        format!("  [{}]  {} questions", group.title(), group.members.len()),
                        GROUP,
                    ));
                    continue;
                }
                Row::Question(question, in_group) => (question, in_group),
            };
            if Some(question.id) == selected {
                selected_line = lines.len();
            }
            let indent = if in_group { "    " } else { "  " };
            let mut spans = vec![Span::raw(format!(
                "{indent}{}  {}",
                question.id,
                safe(&question.ask.request.to_string())
            ))];
            if let Class::Sensitive(sensitive) = question.ask.class {
                spans.push(Span::styled(format!("  ! {}", sensitive.warning()), WARN));
            }
            if model.reason(question.id).is_some() {
                spans.push(Span::raw("  (the agent asks you)"));
            }
            if model.advice(question.id).is_some() {
                spans.push(Span::raw("  (a note of the model)"));
            }
            let line = Line::from(spans);
            lines.push(if Some(question.id) == selected {
                line.style(SELECTED)
            } else {
                line
            });
        }
    }
    if lines.is_empty() {
        lines.push(Line::raw("No open question."));
    }
    // Keep the selected line in view.
    let inner = list.height.saturating_sub(2);
    let scroll = u16::try_from(selected_line)
        .unwrap_or(u16::MAX)
        .saturating_sub(inner.saturating_sub(1));
    frame.render_widget(
        Paragraph::new(lines)
            .block(Block::bordered().title("Open questions"))
            .scroll((scroll, 0)),
        list,
    );
    let title = model
        .selected()
        .map_or_else(|| "Details".to_string(), |q| q.id.to_string());
    frame.render_widget(
        Paragraph::new(details)
            .block(Block::bordered().title(title))
            .wrap(Wrap { trim: false }),
        detail,
    );
}

/// The lines of the details of the selected question.
fn detail_lines(model: &Model) -> Vec<Line<'static>> {
    let Some(question) = model.selected() else {
        return vec![Line::raw("Select a question.")];
    };
    let ask = &question.ask;
    let session = model
        .session(ask.session)
        .map(|s| format!(" ({})", safe(&s.command.join(" "))))
        .unwrap_or_default();
    let mut lines = vec![
        Line::raw(format!(
            "{} wants: {}",
            ask.key,
            safe(&ask.request.to_string())
        )),
        Line::raw(format!(
            "program {}  session {}{session}",
            safe(&ask.program),
            ask.session
        )),
    ];
    if let Class::Sensitive(sensitive) = ask.class {
        lines.push(Line::styled(
            format!(
                "warning: {}; only the exact target, and only you can answer",
                sensitive.warning()
            ),
            WARN,
        ));
    }
    lines.extend(context_lines(ask, model.home()).into_iter().map(Line::raw));
    if let Some(advice) = model.advice(question.id) {
        lines.push(Line::raw(format!(
            "the model notes (untrusted): {}",
            safe(advice.note.as_str())
        )));
    }
    if let Some(reason) = model.reason(question.id) {
        lines.push(Line::styled(
            format!("the agent says (untrusted): {}", safe(reason.as_str())),
            WARN,
        ));
    }
    if let Some(group) = model.selected_group() {
        lines.push(Line::raw(format!(
            "group: {}; A allows, D denies {} open questions",
            group.title(),
            group.members.len()
        )));
    }
    lines.extend(width_lines(model, question));
    let scope = match model.scope() {
        Scope::Run => "[this run]  remember   remember here",
        Scope::Remember => " this run  [remember]  remember here",
        Scope::RememberHere => " this run   remember  [remember here]",
    };
    lines.push(Line::raw(format!("scope  {scope}")));
    if model.scope() == Scope::RememberHere {
        let here = model
            .session(ask.session)
            .and_then(|s| s.workspace.as_ref())
            .map_or_else(
                || "the run has no workspace: pentd keeps no rule".to_string(),
                |w| {
                    format!(
                        "the rule holds only in {}",
                        safe(&w.as_path().to_string_lossy())
                    )
                },
            );
        lines.push(Line::raw(format!("here   {here}")));
    }
    lines.push(Line::raw(format!(
        "resolves: allow {}, deny {} of the open questions of {}",
        model.covered(Decision::Allow),
        model.covered(Decision::Deny),
        ask.key
    )));
    if model.details() {
        lines.push(Line::raw(format!("asked {}", time_text(ask.asked))));
        lines.push(Line::raw(ask.deadline.map_or_else(
            || "waits until you answer, or until the program stops to wait".to_string(),
            |d| {
                format!(
                    "waits {} s in the run, then the access gets a refusal",
                    d.duration().as_secs()
                )
            },
        )));
    }
    lines
}

/// The lines of the width menu of `question`, with the selected place.
fn width_lines(model: &Model, question: &Question) -> Vec<Line<'static>> {
    let width = usize::from(model.width_of(question));
    question
        .ask
        .menu
        .iter()
        .enumerate()
        .map(|(i, target)| {
            let label = if i == 0 { "width" } else { "     " };
            let mark = if i == width { "(•)" } else { "( )" };
            Line::raw(format!("{label}  {mark} {i} {}", safe(&target.to_string())))
        })
        .collect()
}

/// The events tab.
fn draw_events(frame: &mut Frame<'_>, area: Rect, model: &Model) {
    let session = model.session_filter().map_or_else(
        || "each session".to_string(),
        |id| {
            model
                .session(id)
                .map_or_else(|| id.to_string(), |s| format!("{id} {}", s.key))
        },
    );
    let kind = match model.kind_filter() {
        KindFilter::All => "each event",
        KindFilter::Refusals => "refusals",
    };
    let mut title = format!("Events: {session}, {kind}");
    if model.dropped() > 0 {
        title.push_str(&format!(
            "; pentd dropped {} events for this screen",
            model.dropped()
        ));
    }
    let events = model.events();
    let room = usize::from(area.height.saturating_sub(2));
    let start = events.len().saturating_sub(room);
    let lines: Vec<Line<'_>> = events
        .get(start..)
        .unwrap_or_default()
        .iter()
        .map(|event| {
            let key = model
                .session(event.session)
                .map_or_else(|| event.session.to_string(), |s| s.key.to_string());
            let refusal = event.decided_by.is_refusal();
            let text = format!(
                "{}  {key}  {}  {}  by {}  ({})",
                time_text(event.time),
                if refusal { "deny " } else { "allow" },
                safe(&event.request.to_string()),
                safe(&event.program),
                why_text(event.decided_by),
            );
            if refusal {
                Line::styled(text, Style::new().fg(Color::Red))
            } else {
                Line::raw(text)
            }
        })
        .collect();
    let lines = if lines.is_empty() {
        vec![Line::raw("No event.")]
    } else {
        lines
    };
    frame.render_widget(
        Paragraph::new(lines).block(Block::bordered().title(title)),
        area,
    );
}

/// The rules tab: the keys, then the rules of the selected key.
fn draw_rules(frame: &mut Frame<'_>, area: Rect, model: &Model) {
    let (keys, selected) = model.rules();
    let [left, right] =
        Layout::horizontal([Constraint::Length(30), Constraint::Min(10)]).areas(area);
    let mut lines: Vec<Line<'_>> = keys
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            let count = match &entry.rules {
                Ok(rules) => count_text(rules.len()),
                Err(_) => "not valid".to_string(),
            };
            let line = Line::raw(format!("{:<16} {count}", entry.key.as_str()));
            if i == selected {
                line.style(SELECTED)
            } else {
                line
            }
        })
        .collect();
    if lines.is_empty() {
        lines.push(Line::raw("No rules."));
    }
    frame.render_widget(
        Paragraph::new(lines).block(Block::bordered().title("Keys")),
        left,
    );
    let (title, body) = match keys.get(selected) {
        None => ("Rules".to_string(), vec![Line::raw("")]),
        Some(entry) => (
            entry.key.to_string(),
            match &entry.rules {
                Ok(rules) if rules.is_empty() => vec![Line::raw("No rules.")],
                Ok(rules) => rules
                    .iter()
                    .enumerate()
                    .map(|(i, rule)| Line::raw(rule_text(i.saturating_add(1), rule)))
                    .collect(),
                Err(e) => vec![Line::styled(safe(e).into_owned(), WARN)],
            },
        ),
    };
    frame.render_widget(
        Paragraph::new(body)
            .block(Block::bordered().title(title))
            .wrap(Wrap { trim: false }),
        right,
    );
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests;
