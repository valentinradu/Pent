//! The panel of a question about a project policy: the file, why it has no
//! valid signature, the policy in plain words, and its changes since the
//! last signature. A change that removes a restriction is red.

use pent_rules::safe;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::Line;
use ratatui::widgets::{Paragraph, Wrap};
use ratatui::Frame;

use super::{panel, SECTION, WARN};
use crate::monitor::model::{Mark, Model, PolicyView};

/// The lines of the panel of `view`, with the session of its run.
pub(super) fn lines<'a>(model: &Model, view: &'a PolicyView) -> Vec<Line<'a>> {
    let question = &view.question;
    let run = model.session(question.session).map_or_else(
        || question.key.to_string(),
        |s| safe(&s.command.join(" ")).into_owned(),
    );
    let mut lines = vec![
        Line::styled(safe(&view.file()).into_owned(), SECTION),
        Line::raw(format!("The run {run} waits for your answer.")),
        Line::raw(""),
    ];
    for (mark, text) in &view.lines {
        let text = safe(text).into_owned();
        if *mark == Mark::Title {
            lines.push(Line::raw(""));
        }
        let line = match mark {
            Mark::Title => Line::styled(text, SECTION),
            Mark::Plain => Line::raw(format!("  {text}")),
            Mark::Adds => Line::styled(format!("  {text}"), Style::new().fg(Color::Green)),
            Mark::Removes => Line::styled(format!("  {text}"), WARN),
            Mark::Error => Line::styled(text, Style::new().fg(Color::Yellow)),
        };
        lines.push(line);
    }
    lines.push(Line::raw(""));
    lines.push(Line::raw(
        "S signs the policy with your key. d runs with the last signed copy, \
         or with no project policy.",
    ));
    let more = model.policies().len().saturating_sub(1);
    if more > 0 {
        lines.push(Line::raw(format!("{more} more project policies wait.")));
    }
    lines
}

/// Draw the first policy question of `model` into `area`.
pub(super) fn draw(frame: &mut Frame<'_>, area: Rect, model: &Model) {
    let Some(view) = model.policies().first() else {
        return;
    };
    frame.render_widget(
        Paragraph::new(lines(model, view))
            .block(panel(&format!("Project policy {}", view.question.id)))
            .wrap(Wrap { trim: false }),
        area,
    );
}
