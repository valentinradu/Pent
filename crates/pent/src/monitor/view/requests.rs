//! The requests tab: the waiting requests by program, and the details of
//! the selected one with its answer.

use pent_rules::{safe, Class, Decision, FileKind, Question, Request, Scope, Timestamp};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};
use ratatui::Frame;

use super::{panel, DIM, SECTION, SELECTED, WARN};
use crate::commands::answer::{context_lines, time_text};
use crate::monitor::model::{Model, Row};

/// The width of the terminal from which the details stand at the right of
/// the list.
const SIDE_BY_SIDE: u16 = 110;

/// The style of the name of a program.
const PROGRAM: Style = Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD);

/// The style of a text of the agent or of the model: untrusted.
const UNTRUSTED: Style = Style::new().fg(Color::Yellow);

/// Draw the requests tab.
pub(super) fn draw(frame: &mut Frame<'_>, area: Rect, model: &Model) {
    let details = detail_lines(model);
    let (list, detail) = if area.width >= SIDE_BY_SIDE {
        let [list, detail] =
            Layout::horizontal([Constraint::Percentage(45), Constraint::Percentage(55)])
                .areas(area);
        (list, detail)
    } else {
        let height = u16::try_from(details.len())
            .unwrap_or(u16::MAX)
            .saturating_add(2);
        let [list, detail] =
            Layout::vertical([Constraint::Min(3), Constraint::Length(height)]).areas(area);
        (list, detail)
    };
    draw_list(frame, list, model);
    let title = model
        .selected()
        .map_or_else(|| "Details".to_string(), |q| format!("Request {}", q.id));
    frame.render_widget(
        Paragraph::new(details)
            .block(panel(&title))
            .wrap(Wrap { trim: false }),
        detail,
    );
}

/// The kind of a request, as a short label with its color.
fn badge(request: &Request) -> (&'static str, Color) {
    match request {
        Request::File { kind, .. } => match kind {
            FileKind::List => ("list", Color::Blue),
            FileKind::Read => ("read", Color::Green),
            FileKind::Write => ("write", Color::Yellow),
            FileKind::Exec => ("exec", Color::Magenta),
        },
        Request::Domain(_) => ("net", Color::Cyan),
        Request::UnixSocket(_) => ("socket", Color::LightRed),
        Request::Localhost(_) => ("port", Color::LightBlue),
    }
}

/// The target of a request as text: a path below the home directory
/// starts with `~`.
fn target_text(request: &Request, home: Option<&std::path::Path>) -> String {
    let path = |p: &std::path::Path| {
        let shown = home.and_then(|h| p.strip_prefix(h).ok()).map_or_else(
            || p.to_string_lossy().into_owned(),
            |rest| format!("~/{}", rest.to_string_lossy()),
        );
        safe(&shown).into_owned()
    };
    match request {
        Request::File { path: p, .. } | Request::UnixSocket(p) => path(p.as_path()),
        Request::Domain(name) => safe(name.as_str()).into_owned(),
        Request::Localhost(port) => format!("localhost:{port}"),
    }
}

/// The text of a target with the home directory as `~`, for the screen:
/// a path below the home directory starts with `~/`.
fn home_short(text: &str, home: Option<&std::path::Path>) -> String {
    let safe_text = safe(text).into_owned();
    let Some(home) = home.and_then(|h| h.to_str()) else {
        return safe_text;
    };
    let below = format!(" {home}/");
    safe_text.replacen(&below, " ~/", 1)
}

/// What the program wants, as a verb for the details.
const fn verb(request: &Request) -> &'static str {
    match request {
        Request::File { kind, .. } => match kind {
            FileKind::List => "list",
            FileKind::Read => "read",
            FileKind::Write => "write",
            FileKind::Exec => "run",
        },
        Request::Domain(_) => "reach",
        Request::UnixSocket(_) | Request::Localhost(_) => "connect to",
    }
}

/// How long ago `asked` was, in short form.
fn age(asked: Timestamp) -> String {
    let secs = Timestamp::now().0.saturating_sub(asked.0).max(0) / 1000;
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m", secs / 60),
        _ => format!("{}h", secs / 3600),
    }
}

/// The style of a recommendation of the model.
fn recommendation_style(decision: Decision) -> Style {
    match decision {
        Decision::Allow => Style::new().fg(Color::Green),
        Decision::Deny => Style::new().fg(Color::Red),
    }
}

/// The line of one request in the list.
fn request_line(
    model: &Model,
    question: &Question,
    in_group: bool,
    selected: bool,
) -> Line<'static> {
    let indent = if in_group { "    " } else { "  " };
    let marker = if selected { "▸ " } else { "  " };
    let (label, color) = badge(&question.ask.request);
    let mut spans = vec![
        Span::raw(format!("{indent}{marker}")),
        Span::styled(format!("{}  ", question.id), DIM),
        Span::styled(
            format!("{label:<6}"),
            Style::new().fg(color).add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            " {}",
            target_text(&question.ask.request, model.home())
        )),
    ];
    if let Class::Sensitive(sensitive) = question.ask.class {
        spans.push(Span::styled(format!("  ⚠ {}", sensitive.warning()), WARN));
    }
    if model.reason(question.id).is_some() {
        spans.push(Span::styled("  the agent asks you", UNTRUSTED));
    }
    if let Some(advice) = model.advice(question.id) {
        spans.push(match advice.recommendation {
            Some(decision) => Span::styled(
                format!("  model: {}", decision.name()),
                recommendation_style(decision),
            ),
            None => Span::styled("  note", DIM),
        });
    }
    spans.push(Span::styled(format!("  {}", age(question.ask.asked)), DIM));
    let line = Line::from(spans);
    if selected {
        line.style(SELECTED)
    } else {
        line
    }
}

/// The list of the waiting requests, by program.
fn draw_list(frame: &mut Frame<'_>, area: Rect, model: &Model) {
    let selected = model.selected().map(|q| q.id);
    let mut lines = Vec::new();
    let mut selected_line = 0_usize;
    for (key, rows) in model.by_key() {
        if !lines.is_empty() {
            lines.push(Line::raw(""));
        }
        lines.push(Line::from(vec![Span::styled(key.to_string(), PROGRAM)]));
        for row in rows {
            match row {
                Row::Group(group) => lines.push(Line::from(vec![
                    Span::styled(format!("  ▾ {}", group.title()), SECTION),
                    Span::styled(format!(" · {} requests", group.members.len()), DIM),
                ])),
                Row::Question(question, in_group) => {
                    let is_selected = Some(question.id) == selected;
                    if is_selected {
                        selected_line = lines.len();
                    }
                    lines.push(request_line(model, question, in_group, is_selected));
                }
            }
        }
    }
    if lines.is_empty() {
        lines.push(Line::styled("No request waits.", DIM));
    }
    // Keep the selected line in view.
    let inner = area.height.saturating_sub(2);
    let scroll = u16::try_from(selected_line)
        .unwrap_or(u16::MAX)
        .saturating_sub(inner.saturating_sub(1));
    frame.render_widget(
        Paragraph::new(lines)
            .block(panel("Waiting"))
            .scroll((scroll, 0)),
        area,
    );
}

/// A title of a part of the details.
fn section(title: &str) -> Line<'static> {
    Line::styled(title.to_string(), SECTION)
}

/// The lines of the details of the selected request.
fn detail_lines(model: &Model) -> Vec<Line<'static>> {
    let Some(question) = model.selected() else {
        return vec![Line::styled("Select a request.", DIM)];
    };
    let ask = &question.ask;
    let session = model
        .session(ask.session)
        .map(|s| format!(" ({})", safe(&s.command.join(" "))))
        .unwrap_or_default();
    let (label, color) = badge(&ask.request);
    let mut lines = vec![
        Line::from(vec![
            Span::styled(ask.key.to_string(), PROGRAM),
            Span::raw(format!(" wants to {} ", verb(&ask.request))),
            Span::styled(
                target_text(&ask.request, model.home()),
                Style::new().fg(color).add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("  ({label})"), DIM),
        ]),
        Line::styled(
            format!(
                "program {}  session {}{session}",
                safe(&ask.program),
                ask.session
            ),
            DIM,
        ),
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
    let facts = context_lines(ask, model.home());
    if !facts.is_empty() {
        lines.push(Line::raw(""));
        lines.push(section("Why"));
        lines.extend(facts.into_iter().map(Line::raw));
    }
    if let Some(advice) = model.advice(question.id) {
        lines.push(Line::raw(""));
        lines.push(section("Advisor (a model; untrusted)"));
        if let Some(decision) = advice.recommendation {
            lines.push(Line::from(vec![
                Span::raw("the model recommends "),
                Span::styled(
                    decision.name().to_string(),
                    recommendation_style(decision).add_modifier(Modifier::BOLD),
                ),
                Span::styled("  (r accepts it)", DIM),
            ]));
        }
        lines.push(Line::styled(
            format!(
                "the model notes (untrusted): {}",
                safe(advice.note.as_str())
            ),
            UNTRUSTED,
        ));
    }
    if let Some(reason) = model.reason(question.id) {
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            format!("the agent says (untrusted): {}", safe(reason.as_str())),
            WARN,
        ));
    }
    lines.push(Line::raw(""));
    lines.push(section("Answer"));
    lines.extend(answer_lines(model, question));
    if model.details() {
        lines.push(Line::raw(""));
        lines.push(Line::styled(format!("asked {}", time_text(ask.asked)), DIM));
        lines.push(Line::styled(
            ask.deadline.map_or_else(
                || "waits until you answer, or until the program stops to wait".to_string(),
                |d| {
                    format!(
                        "waits {} s in the run, then the access gets a refusal",
                        d.duration().as_secs()
                    )
                },
            ),
            DIM,
        ));
    }
    lines
}

/// The lines of the answer: the width menu, the scope, the group and what
/// the answer resolves.
fn answer_lines(model: &Model, question: &Question) -> Vec<Line<'static>> {
    let ask = &question.ask;
    let width = usize::from(model.width_of(question));
    let mut lines: Vec<Line<'static>> = ask
        .menu
        .iter()
        .enumerate()
        .map(|(i, target)| {
            let label = if i == 0 { "width" } else { "     " };
            let mark = if i == width { "(•)" } else { "( )" };
            let text = format!(
                "{label}  {mark} {i} {}",
                home_short(&target.to_string(), model.home())
            );
            if i == width {
                Line::styled(text, Style::new().add_modifier(Modifier::BOLD))
            } else {
                Line::raw(text)
            }
        })
        .collect();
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
    if let Some(group) = model.selected_group() {
        lines.push(Line::raw(format!(
            "group: {}; A allows, D denies {} waiting requests",
            group.title(),
            group.members.len()
        )));
    }
    lines.push(Line::styled(
        format!(
            "resolves: allow {}, deny {} of the waiting requests of {}",
            model.covered(Decision::Allow),
            model.covered(Decision::Deny),
            ask.key
        ),
        DIM,
    ));
    lines
}
