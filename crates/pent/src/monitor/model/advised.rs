//! The keys that accept a recommendation of the advisor. The model reads
//! text that the program controls (the path, the command line, the
//! content of the file), so a recommendation can be the work of an
//! attacker. Thus only a key of the human accepts one:
//!
//! - **`r`** answers the selected question with the decision of its
//!   recommendation, with the width and the scope that the human selected,
//!   as `a` or `d` does.
//! - **`R`, then `R` again** answers each open question that has a
//!   recommendation, with its exact target and the selected scope. The
//!   first `R` only shows how many allows and denies would go; any other
//!   key between the two cancels it, and the second `R` sends only the
//!   same answers that the first one showed. A sensitive question never goes in a
//!   bulk answer, and neither does a question whose exact answer would
//!   also decide another open question: the human answers each of them.

use pent_rules::{Answer, Class, Decision, MenuIndex, Message, Source};

use super::confirm::SETTLE_TIME;
use super::{Action, Model};
use crate::daemon::queue::Resolving;

impl Model {
    /// The recommendation of the advisor for the selected question.
    fn selected_recommendation(&self) -> Option<Decision> {
        let question = self.selected()?;
        self.advice(question.id)?.recommendation
    }

    /// `r`: answer the selected question as the advisor recommends. When
    /// the recommendation of the selected question changed less than
    /// [`SETTLE_TIME`] ago, the key only says so, and the next `r` answers:
    /// the program can start a new advice just before the key.
    pub(super) fn accept_recommendation(&mut self) -> Vec<Action> {
        if let Some((id, at)) = self.advice_changed.take() {
            if self.selected == Some(id) && self.now().saturating_duration_since(at) < SETTLE_TIME {
                self.status = Some(
                    "the recommendation changed: check it, then press r again".to_string(),
                );
                return Vec::new();
            }
        }
        match self.selected_recommendation() {
            Some(decision) => self.answer(decision),
            None => {
                self.status = Some("the advisor gives no recommendation for this request".into());
                Vec::new()
            }
        }
    }

    /// The bulk answers of `R`: an exact answer with the selected scope for
    /// each normal open question with a recommendation, whose answer
    /// decides no other open question.
    fn bulk_answers(&self) -> Vec<Answer> {
        self.questions
            .iter()
            .filter(|q| q.ask.class == Class::Normal)
            .filter_map(|q| {
                let decision = self.advice(q.id)?.recommendation?;
                let target = q.ask.menu.first()?;
                let resolving =
                    Resolving::new(&q.ask.key, q.ask.session, target, decision, self.scope);
                let alone = self
                    .questions
                    .iter()
                    .all(|other| other.id == q.id || !resolving.resolves(&other.ask));
                alone.then_some(Answer {
                    id: q.id,
                    decision,
                    width: MenuIndex(0),
                    scope: self.scope,
                    source: Source::Human,
                })
            })
            .collect()
    }

    /// `R`: the first press shows what would go, the second sends it. When
    /// the answers changed between the two (a new question, a new advice),
    /// the second press only shows the new count.
    pub(super) fn accept_all(&mut self) -> Vec<Action> {
        let answers = self.bulk_answers();
        if answers.is_empty() {
            self.accept_all_armed = None;
            self.status = Some("no recommendation can go in a bulk answer".into());
            return Vec::new();
        }
        let allows = answers
            .iter()
            .filter(|a| a.decision == Decision::Allow)
            .count();
        let denies = answers.len().saturating_sub(allows);
        if self.accept_all_armed.as_ref() != Some(&answers) {
            self.status = Some(format!(
                "R again accepts {} recommendations of the model: {allows} allow, {denies} deny",
                answers.len()
            ));
            self.accept_all_armed = Some(answers);
            return Vec::new();
        }
        self.accept_all_armed = None;
        self.status = Some(format!(
            "{} recommendations accepted: {allows} allow, {denies} deny",
            answers.len()
        ));
        answers
            .into_iter()
            .map(|a| Action::Send(Message::Answer(a)))
            .collect()
    }

    /// Cancel a first `R` at any other key.
    pub(super) fn disarm_accept_all(&mut self) {
        self.accept_all_armed = None;
    }
}
