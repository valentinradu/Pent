//! What changes the model: the messages of pentd, and the rule files.

use pent_rules::{Message, QuestionId, RejectReason};

use super::{confirm, Action, KeyRules, Model, PolicyFile, Tab, MAX_EVENTS};

impl Model {
    /// Take a message of pentd. A change of the selection or of its group
    /// is a change that the human did not make (SEC-1).
    pub(crate) fn apply(&mut self, message: Message) -> Vec<Action> {
        let before = self.selected_group().cloned();
        let actions = self.apply_inner(message);
        if self.selected_group() != before.as_ref() {
            self.mark_changed();
        }
        actions
    }

    /// [`Model::apply`] without the record of a change of the group.
    fn apply_inner(&mut self, message: Message) -> Vec<Action> {
        match message {
            Message::Question(question) => {
                let id = question.id;
                match self.questions.iter_mut().find(|q| q.id == id) {
                    Some(old) => {
                        let changed = !confirm::same_answer(old, &question);
                        *old = question;
                        if changed && self.selected == Some(id) {
                            self.unconfirmed = true;
                            self.mark_changed();
                        }
                    }
                    None => self.questions.push(question),
                }
                self.refresh_groups();
                if self.selected.is_none() {
                    self.selected = Some(id);
                    self.unconfirmed = true;
                    self.mark_changed();
                }
            }
            Message::Verdict(verdict) => {
                self.remove(verdict.id);
                // The monitor names a question a request.
                let text = crate::commands::answer::verdict_text(&verdict);
                self.status = Some(
                    text.strip_prefix("question ")
                        .map_or_else(|| text.clone(), |rest| format!("request {rest}")),
                );
                if verdict.scope.keeps_rule() && self.tab == Tab::Rules {
                    return vec![Action::LoadRules];
                }
            }
            Message::Rejected(rejected) => {
                // A question that pentd does not know any more leaves the
                // screen.
                if let (Some(id), RejectReason::UnknownQuestion) = (rejected.id, rejected.reason) {
                    self.remove(id);
                }
                let id = rejected.id.map(|id| format!("{id}: ")).unwrap_or_default();
                self.status = Some(format!("{id}{}", rejected.reason));
            }
            Message::Gone(id) if self.remove_policy(id) => {
                self.status = Some(format!("{id}: the run of the project policy ended"));
            }
            Message::Gone(id) => {
                self.remove(id);
                self.status = Some(format!("{id}: pentd dropped the request of an ended run"));
            }
            Message::Session(info) => match self.sessions.iter_mut().find(|s| s.id == info.id) {
                Some(old) => *old = info,
                None => self.sessions.push(info),
            },
            Message::Event(event) => {
                if self.events.len() >= MAX_EVENTS {
                    self.events.pop_front();
                }
                self.events.push_back(event);
            }
            Message::EventsDropped(dropped) => {
                self.dropped = self.dropped.saturating_add(dropped.count);
            }
            Message::PolicyQuestion(question) => self.add_policy(question),
            Message::PolicyAnswer(answer) => self.policy_answered(answer),
            Message::Justify(justification)
                if self.questions.iter().any(|q| q.id == justification.id) =>
            {
                self.reasons.insert(justification.id, justification.reason);
            }
            _ => {}
        }
        Vec::new()
    }

    /// Take the rule files that the loop read.
    pub(crate) fn set_rules(&mut self, rules: Vec<KeyRules>, policies: Vec<PolicyFile>) {
        self.rules = rules;
        self.policy_files = policies;
        let len = self.rules.len().saturating_add(self.policy_files.len());
        self.rules_selected = self.rules_selected.min(len.saturating_sub(1));
    }

    /// Remove the question `id`. When it was the selected one, the next
    /// question on the screen takes its place, or else the one before, and
    /// the next answer key does not answer it (SEC-1).
    fn remove(&mut self, id: QuestionId) {
        let ordered: Vec<QuestionId> = self.ordered().iter().map(|q| q.id).collect();
        self.questions.retain(|q| q.id != id);
        self.refresh_groups();
        self.widths.remove(&id);
        self.reasons.remove(&id);
        if self.selected != Some(id) {
            return;
        }
        let place = ordered.iter().position(|i| *i == id).unwrap_or(0);
        self.selected = ordered
            .get(place.saturating_add(1))
            .or_else(|| place.checked_sub(1).and_then(|p| ordered.get(p)))
            .copied();
        self.unconfirmed = self.selected.is_some();
        self.mark_changed();
    }
}
