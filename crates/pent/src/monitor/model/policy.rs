//! The questions about project policies in the monitor: a run waits at its
//! start for the human, who signs the policy (`S`) or declines it (`d`).
//!
//! While a policy question is open, the requests tab shows it in place of
//! the requests, and the answer keys of the requests do nothing. The keys
//! act on the first policy question, in the order of arrival. As for a
//! request (SEC-1), a policy that came less than
//! [`SETTLE_TIME`](super::confirm::SETTLE_TIME) ago needs the key twice.

use std::path::Path;

use pent_rules::policy::explain::{changes, describe};
use pent_rules::{
    project_policy, Message, PolicyAnswer, PolicyChoice, PolicyQuestion, QuestionId, PROJECT_FILE,
};

use super::{Action, Key, Model};

/// The kind of a line of a policy on the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mark {
    /// A title.
    Title,
    /// A line of the policy.
    Plain,
    /// A change that adds a restriction.
    Adds,
    /// A change that removes a restriction.
    Removes,
    /// An error.
    Error,
}

/// A policy question, with its text in plain words.
#[derive(Debug, Clone)]
pub(crate) struct PolicyView {
    /// The question.
    pub(crate) question: PolicyQuestion,
    /// The lines for the screen. Each one is untrusted: the view escapes
    /// it.
    pub(crate) lines: Vec<(Mark, String)>,
    /// True when the text is a valid project policy. Pent signs only a
    /// valid policy.
    pub(crate) valid: bool,
}

impl PolicyView {
    /// The view of `question`, with the home directory `home`.
    pub(crate) fn of(question: PolicyQuestion, home: Option<&Path>) -> Self {
        let folder = question.ask.folder.as_path();
        let mut lines = vec![(Mark::Error, question.ask.problem.clone())];
        let body = project_policy(&question.ask.text, folder, home);
        let valid = body.is_ok();
        match &body {
            Ok(body) => {
                lines.push((Mark::Title, "The policy:".to_string()));
                lines.extend(describe(body).into_iter().map(|l| (Mark::Plain, l)));
            }
            Err(e) => lines.push((Mark::Error, format!("the file is not valid: {e}"))),
        }
        let old = question
            .ask
            .verified
            .as_deref()
            .map(|text| project_policy(text, folder, home));
        match (old, &body) {
            (None, _) => lines.push((Mark::Title, "No signed copy: a new policy.".to_string())),
            (Some(Ok(old)), Ok(body)) => {
                lines.push((Mark::Title, "Changes since the last signature:".to_string()));
                let list = changes(&old, body);
                if list.is_empty() {
                    lines.push((Mark::Plain, "no change".to_string()));
                }
                for change in list {
                    if change.removes {
                        lines.push((
                            Mark::Removes,
                            format!("REMOVES a restriction: {}", change.text),
                        ));
                    } else {
                        lines.push((Mark::Adds, format!("adds: {}", change.text)));
                    }
                }
            }
            (Some(Err(e)), _) => {
                lines.push((Mark::Error, format!("the signed copy is not valid: {e}")));
            }
            (Some(Ok(_)), Err(_)) => {}
        }
        Self {
            question,
            lines,
            valid,
        }
    }

    /// The place of the file, as text.
    pub(crate) fn file(&self) -> String {
        self.question
            .ask
            .folder
            .as_path()
            .join(PROJECT_FILE)
            .display()
            .to_string()
    }
}

impl Model {
    /// The open policy questions, in the order of arrival.
    pub(crate) fn policies(&self) -> &[PolicyView] {
        &self.policies
    }

    /// Take a policy question of pentd.
    pub(super) fn add_policy(&mut self, question: PolicyQuestion) {
        if self.policies.iter().any(|p| p.question.id == question.id) {
            return;
        }
        let view = PolicyView::of(question, self.home.as_deref());
        if self.policies.is_empty() {
            self.policy_unconfirmed = true;
            self.mark_changed();
        }
        self.policies.push(view);
    }

    /// Remove the policy question `id`. Returns true when the monitor had
    /// it.
    pub(super) fn remove_policy(&mut self, id: QuestionId) -> bool {
        let Some(place) = self.policies.iter().position(|p| p.question.id == id) else {
            return false;
        };
        self.policies.remove(place);
        if place == 0 && !self.policies.is_empty() {
            // Another policy takes the place on the screen.
            self.policy_unconfirmed = true;
            self.mark_changed();
        }
        true
    }

    /// Take the answer to a policy question.
    pub(super) fn policy_answered(&mut self, answer: PolicyAnswer) {
        let file = self
            .policies
            .iter()
            .find(|p| p.question.id == answer.id)
            .map(PolicyView::file);
        if !self.remove_policy(answer.id) {
            return;
        }
        let file = pent_rules::safe(&file.unwrap_or_default()).into_owned();
        self.status = Some(match answer.choice {
            PolicyChoice::Signed => format!("{file}: signed; the run goes on"),
            PolicyChoice::Verified => format!("{file}: the run uses the last signed copy"),
        });
    }

    /// A key while a policy question is open, or `None` when no policy
    /// question is open.
    pub(super) fn policy_key(&mut self, key: Key) -> Option<Vec<Action>> {
        let first = self.policies.first()?;
        let id = first.question.id;
        let valid = first.valid;
        let answer = matches!(key, Key::Char('S' | 'd'));
        if answer && self.policy_unconfirmed {
            self.policy_unconfirmed = false;
            if self.changed_recently() {
                self.status =
                    Some("a new project policy: read it, then press the key again".to_string());
                return Some(Vec::new());
            }
        }
        Some(match key {
            Key::Char('S') if !valid => {
                self.status = Some("pent signs only a valid policy; press d".to_string());
                Vec::new()
            }
            Key::Char('S') => vec![Action::SignPolicy(Box::new(first.question.clone()))],
            Key::Char('d') => vec![Action::Send(Message::PolicyAnswer(PolicyAnswer {
                id,
                choice: PolicyChoice::Verified,
            }))],
            Key::Char('a' | 'A' | 'D') => {
                self.status = Some("answer the project policy first: S or d".to_string());
                Vec::new()
            }
            _ => Vec::new(),
        })
    }
}
