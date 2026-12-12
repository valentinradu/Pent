//! The view of `pent monitor`: it draws a [`Model`] into a frame. The
//! requests tab is in [`requests`].
//!
//! Each text that a program chose (a path, a name, a command line) goes
//! through [`safe`], so it cannot hold a control sequence for the terminal.

mod layers;
mod policy;
mod requests;

use pent_rules::safe;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Padding, Paragraph, Wrap};
use ratatui::Frame;

use super::model::{KindFilter, Model, Tab};
use crate::commands::answer::{event_why, time_text};
use crate::commands::rules::{count_text, rule_text};

/// The style of a warning.
pub(super) const WARN: Style = Style::new().fg(Color::Red).add_modifier(Modifier::BOLD);

/// The style of the selected line.
pub(super) const SELECTED: Style = Style::new()
    .bg(Color::DarkGray)
    .add_modifier(Modifier::BOLD);

/// The style of a title of a part.
pub(super) const SECTION: Style = Style::new().fg(Color::Blue).add_modifier(Modifier::BOLD);

/// The style of a text of less weight.
pub(super) const DIM: Style = Style::new().add_modifier(Modifier::DIM);

/// The style of the selected tab.
const TAB: Style = Style::new()
    .fg(Color::Black)
    .bg(Color::Cyan)
    .add_modifier(Modifier::BOLD);

/// A panel with round corners and a title.
pub(super) fn panel(title: &str) -> Block<'static> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(DIM)
        .padding(Padding::horizontal(1))
        .title(Span::styled(
            format!(" {title} "),
            Style::new().add_modifier(Modifier::BOLD),
        ))
}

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
        Tab::Questions => requests::draw(frame, body, model),
        Tab::Events => draw_events(frame, body, model),
        Tab::Rules => draw_rules(frame, body, model),
    }
    let text = model.status().unwrap_or_default();
    frame.render_widget(
        Paragraph::new(text.to_string()).style(Style::new().fg(Color::Yellow)),
        status,
    );
    let keys: &[(&str, &str)] = match model.tab() {
        Tab::Questions if !model.policies().is_empty() => &[
            ("S", "sign"),
            ("d", "use the signed copy"),
            ("tab", "next"),
            ("q", "quit"),
        ],
        Tab::Questions => &[
            ("a", "allow"),
            ("d", "deny"),
            ("A/D", "group"),
            ("←→", "width"),
            ("s", "scope"),
            ("space", "open"),
            ("⏎", "details"),
            ("↑↓", "select"),
            ("tab", "next"),
            ("q", "quit"),
        ],
        Tab::Events => &[
            ("f", "session"),
            ("r", "refusals"),
            ("tab", "next"),
            ("q", "quit"),
        ],
        Tab::Rules => &[("↑↓", "key"), ("tab", "next"), ("q", "quit")],
    };
    let spans: Vec<Span<'_>> = keys
        .iter()
        .flat_map(|(key, label)| {
            [
                Span::styled(
                    format!(" {key}"),
                    Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!(" {label} "), DIM),
            ]
        })
        .collect();
    frame.render_widget(Paragraph::new(Line::from(spans)), help);
}

/// The line of the name and the tabs.
fn draw_tabs(frame: &mut Frame<'_>, area: Rect, model: &Model) {
    let mut spans = vec![Span::styled(
        " pent ",
        Style::new()
            .fg(Color::Black)
            .bg(Color::White)
            .add_modifier(Modifier::BOLD),
    )];
    spans.push(Span::raw(" "));
    for tab in Tab::ALL {
        let title = match tab {
            Tab::Questions => format!(
                " Requests ({}) ",
                model.open().saturating_add(model.policies().len())
            ),
            Tab::Events => " Events ".to_string(),
            Tab::Rules => " Rules ".to_string(),
        };
        if tab == model.tab() {
            spans.push(Span::styled(title, TAB));
        } else {
            spans.push(Span::raw(title));
        }
        spans.push(Span::raw(" "));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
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
    if let Some(layers) = model
        .session_filter()
        .and_then(|id| model.session(id))
        .and_then(layers::layers_text)
    {
        title.push_str(&format!("; {layers}"));
    }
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
                safe(&event_why(event)),
            );
            if refusal {
                Line::styled(text, Style::new().fg(Color::Red))
            } else {
                Line::raw(text)
            }
        })
        .collect();
    let lines = if lines.is_empty() {
        vec![Line::styled("No event.", DIM)]
    } else {
        lines
    };
    frame.render_widget(Paragraph::new(lines).block(panel(&title)), area);
}

/// The rules tab: the keys with the remembered answers and the policy
/// files, then the rules or the lines of the selected one.
fn draw_rules(frame: &mut Frame<'_>, area: Rect, model: &Model) {
    let (keys, selected) = model.rules();
    let files = model.policy_files();
    let [left, right] =
        Layout::horizontal([Constraint::Length(30), Constraint::Min(10)]).areas(area);
    let mark = |i: usize, line: Line<'static>| {
        if i == selected {
            line.style(SELECTED)
        } else {
            line
        }
    };
    let mut lines: Vec<Line<'_>> = keys
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            let count = match &entry.rules {
                Ok(rules) => count_text(rules.len()),
                Err(_) => "not valid".to_string(),
            };
            mark(i, Line::raw(format!("{:<16} {count}", entry.key.as_str())))
        })
        .collect();
    if lines.is_empty() {
        lines.push(Line::styled("No rules.", DIM));
    }
    if !files.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::styled("Policies", SECTION));
        for (i, file) in files.iter().enumerate() {
            let line = Line::raw(safe(&file.name).into_owned());
            lines.push(mark(keys.len().saturating_add(i), line));
        }
    }
    frame.render_widget(
        Paragraph::new(lines).block(panel("Remembered and policies")),
        left,
    );
    let (title, body) = if let Some(entry) = keys.get(selected) {
        (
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
        )
    } else if let Some(file) = selected.checked_sub(keys.len()).and_then(|i| files.get(i)) {
        (
            safe(&file.name).into_owned(),
            match &file.lines {
                Ok(lines) if lines.is_empty() => vec![Line::raw("No line.")],
                Ok(lines) => lines
                    .iter()
                    .map(|l| Line::raw(safe(l).into_owned()))
                    .collect(),
                Err(e) => vec![Line::styled(safe(e).into_owned(), WARN)],
            },
        )
    } else {
        ("Rules".to_string(), vec![Line::raw("")])
    };
    frame.render_widget(
        Paragraph::new(body)
            .block(panel(&title))
            .wrap(Wrap { trim: false }),
        right,
    );
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests;
