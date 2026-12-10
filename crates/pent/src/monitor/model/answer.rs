//! The answers of `pent monitor`: the answer to the selected question, and
//! the answers to its group. pentd checks each one.

use pent_rules::{Answer, Decision, MenuIndex, Message, QuestionId, Source};

use super::super::group::{Group, Reach};
use super::{Action, Model};
use crate::daemon::queue::Resolving;

impl Model {
    /// The answer to the selected question.
    pub(super) fn answer(&mut self, decision: Decision) -> Vec<Action> {
        let Some(question) = self.selected() else {
            return Vec::new();
        };
        let answer = Answer {
            id: question.id,
            decision,
            width: MenuIndex(self.width_of(question)),
            scope: self.scope,
            source: Source::Human,
        };
        self.status = Some(format!("{}: {} sent", answer.id, decision.name()));
        vec![Action::Send(Message::Answer(answer))]
    }

    /// The answers to the group of the selected question: one answer with
    /// the target of the group, or an exact answer for each question. Each
    /// one is an ordinary answer, which pentd checks.
    pub(super) fn answer_group(&mut self, decision: Decision) -> Vec<Action> {
        let Some(group) = self.selected_group().cloned() else {
            self.status = Some("the selected question is in no group".to_string());
            return Vec::new();
        };
        let answer = |id, width| {
            Action::Send(Message::Answer(Answer {
                id,
                decision,
                width: MenuIndex(width),
                scope: self.scope,
                source: Source::Human,
            }))
        };
        let actions = match &group.reach {
            Reach::Width {
                anchor,
                width,
                target,
            } if !self.decides_more(&group, *anchor, target, decision) => {
                vec![answer(*anchor, *width)]
            }
            // A deny of a kind refuses the wider kinds too (RU-2), so the
            // target of the group can resolve questions that the group does
            // not show: each question gets its exact target (SEC-9). An
            // exact deny can still resolve such a question (a deny of `read
            // P` refuses `write P`): then nothing goes.
            Reach::Width { .. } | Reach::Each => {
                let more = group.members.iter().any(|id| {
                    let exact = self
                        .questions
                        .iter()
                        .find(|q| q.id == *id)
                        .and_then(|q| q.ask.menu.first());
                    exact.is_none_or(|t| self.decides_more(&group, *id, t, decision))
                });
                if more {
                    self.status = Some(
                        "the answer also decides questions outside the group: answer each question"
                            .to_string(),
                    );
                    return Vec::new();
                }
                group.members.iter().map(|id| answer(*id, 0)).collect()
            }
        };
        self.status = Some(format!(
            "a group of {}: {} sent",
            group.members.len(),
            decision.name()
        ));
        actions
    }

    /// Return true if an answer with `target` to `anchor` and `decision`
    /// resolves an open question that is not in `group`. The rule is the
    /// one of pentd (`queue::Resolving`).
    fn decides_more(
        &self,
        group: &Group,
        anchor: QuestionId,
        target: &pent_rules::Target,
        decision: Decision,
    ) -> bool {
        let Some(question) = self.questions.iter().find(|q| q.id == anchor) else {
            return true;
        };
        let answer = Resolving::new(
            &question.ask.key,
            question.ask.session,
            target,
            decision,
            self.scope,
        );
        self.questions
            .iter()
            .any(|q| !group.members.contains(&q.id) && answer.resolves(&q.ask))
    }
}
