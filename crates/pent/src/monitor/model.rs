//! The model of `pent monitor`: the state of the screen, without I/O.
//!
//! The model takes the messages of pentd ([`Model::apply`]) and the keys of
//! the user ([`Model::key`]), and it returns the [`Action`]s for the loop:
//! a message to send, a read of the rule files, or the end. Thus the tests
//! cover each rule of the screen without a terminal and without pentd.
//!
//! - **The questions** are grouped by root program (the key), in the order
//!   of the first question of each key. Inside a key, the groups of
//!   [`super::group`] come first, each with its questions, and then the
//!   other questions, in the order of the asks.
//! - **A group answer** (`A`, `D`) decides each question of the group of
//!   the selected question with ordinary answers: one answer with the
//!   target of the group, or an exact answer for each question.
//! - **An answer** names the selected place in the width menu and the
//!   scope. pentd checks it (`docs/security/pentd.md`, QU-3); the model only
//!   builds it. A sensitive question has only its exact target in its menu.
//! - **The events** keep the last [`MAX_EVENTS`], with a filter by session
//!   and by kind. pentd can drop events for a slow monitor; the model counts
//!   them, so the screen shows each loss.

mod answer;
mod confirm;
mod keys;

use std::collections::{HashMap, VecDeque};

use pent_rules::{
    Decision, Event, Message, Question, QuestionId, RejectReason, Rule, RuleKey, Scope, SessionId,
    SessionInfo,
};

use super::group::Group;
use crate::daemon::queue::Resolving;

/// A line of the list of the questions under one key.
#[derive(Debug, Clone)]
pub(crate) enum Row<'a> {
    /// The title of a group; its questions follow.
    Group(Group),
    /// A question, and whether it is in the group above it.
    Question(&'a Question, bool),
}

/// The most events that the monitor keeps.
const MAX_EVENTS: usize = 2000;

/// A tab of the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tab {
    /// The open questions.
    Questions,
    /// The events of the sessions.
    Events,
    /// The saved rules.
    Rules,
}

impl Tab {
    /// The tabs, in the order of the screen.
    pub(crate) const ALL: [Self; 3] = [Self::Questions, Self::Events, Self::Rules];

    /// The tab after this one, or before it for `back`.
    fn next(self, back: bool) -> Self {
        let i = Self::ALL.iter().position(|t| *t == self).unwrap_or(0);
        let n = Self::ALL.len();
        let j = if back { (i + n - 1) % n } else { (i + 1) % n };
        Self::ALL.get(j).copied().unwrap_or(Self::Questions)
    }
}

/// A key of the user, without the terminal library.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Key {
    Up,
    Down,
    Left,
    Right,
    Tab,
    BackTab,
    Enter,
    Esc,
    Char(char),
}

/// What the loop must do after a message or a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Action {
    /// Send this message to pentd.
    Send(Message),
    /// Read the rule files again, and give them to [`Model::set_rules`].
    LoadRules,
    /// Open this file of the selected question in the editor of the user.
    Open(std::path::PathBuf),
    /// End the monitor.
    Quit,
}

/// Which events the events tab shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KindFilter {
    /// Each event.
    All,
    /// Only the refusals.
    Refusals,
}

/// The rules of one key, or the error of its file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyRules {
    /// The key.
    pub(crate) key: RuleKey,
    /// The rules in the order of the file, or the text of the error.
    pub(crate) rules: Result<Vec<Rule>, String>,
}

/// The state of the screen.
#[derive(Debug)]
pub(crate) struct Model {
    questions: Vec<Question>,
    /// The selected place in the menu of each question.
    widths: HashMap<QuestionId, u16>,
    /// The reason of the agent for each question that it skipped. It is
    /// untrusted.
    reasons: HashMap<QuestionId, pent_rules::AgentReason>,
    /// The advice of the advisor for each question that has one.
    advices: HashMap<QuestionId, pent_rules::Advice>,
    selected: Option<QuestionId>,
    scope: Scope,
    details: bool,
    sessions: Vec<SessionInfo>,
    events: VecDeque<Event>,
    dropped: u64,
    tab: Tab,
    session_filter: Option<SessionId>,
    kind_filter: KindFilter,
    rules: Vec<KeyRules>,
    rules_selected: usize,
    status: Option<String>,
    /// The home directory of the user, for the description of a known
    /// place.
    home: Option<std::path::PathBuf>,
    /// The groups of the open questions, in the order of their first
    /// question (see [`Model::refresh_groups`]).
    groups: Vec<Group>,
    /// True when the selection changed with no key of the human: the
    /// selected question went and another one took its place, the first
    /// question came when nothing was selected, or pentd sent the selected
    /// question again with other content. The next answer key then does
    /// not answer (SEC-1).
    unconfirmed: bool,
    /// The group of the selection at the last key of the human. A group
    /// answer goes only when the group is still the same (SEC-1).
    seen_group: Option<Group>,
    /// The time of the last change of the selection or of its group with
    /// no key of the human (see [`confirm`]).
    changed_at: Option<std::time::Instant>,
    /// The time of a test, in place of the clock.
    #[cfg(test)]
    fixed_now: Option<std::time::Instant>,
}

impl Default for Model {
    fn default() -> Self {
        Self {
            questions: Vec::new(),
            widths: HashMap::new(),
            reasons: HashMap::new(),
            advices: HashMap::new(),
            selected: None,
            scope: Scope::Run,
            details: false,
            sessions: Vec::new(),
            events: VecDeque::new(),
            dropped: 0,
            tab: Tab::Questions,
            session_filter: None,
            kind_filter: KindFilter::All,
            rules: Vec::new(),
            rules_selected: 0,
            home: None,
            groups: Vec::new(),
            status: None,
            unconfirmed: false,
            seen_group: None,
            changed_at: None,
            #[cfg(test)]
            fixed_now: None,
        }
    }
}

impl Model {
    /// Set the home directory of the user, for the description of a known
    /// place.
    pub(crate) fn set_home(&mut self, home: Option<std::path::PathBuf>) {
        self.home = home;
        self.refresh_groups();
    }

    /// Make the groups again, after a change of the questions, of the
    /// scope or of the home directory. The screen and the keys read the
    /// groups often, so the model keeps them.
    fn refresh_groups(&mut self) {
        self.groups = super::group::groups(&self.questions, self.home.as_deref(), self.scope);
        let place = |id: &QuestionId| self.questions.iter().position(|q| q.id == *id);
        self.groups
            .sort_by_key(|g| g.members.first().and_then(place));
    }

    /// The home directory of the user, when it is known.
    pub(crate) fn home(&self) -> Option<&std::path::Path> {
        self.home.as_deref()
    }

    // ── What the view reads ─────────────────────────────────────────────

    /// The tab on the screen.
    pub(crate) const fn tab(&self) -> Tab {
        self.tab
    }

    /// The last status line: the result of an answer or an error.
    pub(crate) fn status(&self) -> Option<&str> {
        self.status.as_deref()
    }

    /// The scope of the next answer.
    pub(crate) const fn scope(&self) -> Scope {
        self.scope
    }

    /// True when the details of the selected question show.
    pub(crate) const fn details(&self) -> bool {
        self.details
    }

    /// The number of open questions.
    pub(crate) fn open(&self) -> usize {
        self.questions.len()
    }

    /// The lines of the list under each key: each key in the order of its
    /// first question; under it, each group of the key with its questions,
    /// then the other questions in the order of the asks.
    pub(crate) fn by_key(&self) -> Vec<(&RuleKey, Vec<Row<'_>>)> {
        let mut keys: Vec<&RuleKey> = Vec::new();
        for question in &self.questions {
            if !keys.contains(&&question.ask.key) {
                keys.push(&question.ask.key);
            }
        }
        let by_id: HashMap<QuestionId, &Question> =
            self.questions.iter().map(|q| (q.id, q)).collect();
        let question = |id: &QuestionId| by_id.get(id).copied();
        keys.into_iter()
            .map(|key| {
                let mut rows = Vec::new();
                let mut grouped = std::collections::HashSet::new();
                for group in &self.groups {
                    let members: Vec<&Question> =
                        group.members.iter().filter_map(question).collect();
                    if members.first().is_none_or(|q| q.ask.key != *key) {
                        continue;
                    }
                    rows.push(Row::Group(group.clone()));
                    for member in members {
                        grouped.insert(member.id);
                        rows.push(Row::Question(member, true));
                    }
                }
                for q in self.questions.iter().filter(|q| q.ask.key == *key) {
                    if !grouped.contains(&q.id) {
                        rows.push(Row::Question(q, false));
                    }
                }
                (key, rows)
            })
            .collect()
    }

    /// The questions in the order of the screen.
    fn ordered(&self) -> Vec<&Question> {
        self.by_key()
            .into_iter()
            .flat_map(|(_, rows)| rows)
            .filter_map(|row| match row {
                Row::Question(question, _) => Some(question),
                Row::Group(_) => None,
            })
            .collect()
    }

    /// The group of the selected question, when it is in one.
    pub(crate) fn selected_group(&self) -> Option<&Group> {
        let id = self.selected?;
        self.groups.iter().find(|g| g.members.contains(&id))
    }

    /// The selected question.
    pub(crate) fn selected(&self) -> Option<&Question> {
        let id = self.selected?;
        self.questions.iter().find(|q| q.id == id)
    }

    /// The selected place in the menu of `question`.
    pub(crate) fn width_of(&self, question: &Question) -> u16 {
        self.widths.get(&question.id).copied().unwrap_or(0)
    }

    /// The number of open questions that an answer with `decision`, the
    /// selected target and the selected scope resolves, also the selected
    /// one. The rule is the one of pentd (`queue::Resolving`).
    pub(crate) fn covered(&self, decision: Decision) -> usize {
        let Some(question) = self.selected() else {
            return 0;
        };
        let Some(target) = question.ask.menu.get(usize::from(self.width_of(question))) else {
            return 0;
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
            .filter(|q| q.id == question.id || answer.resolves(&q.ask))
            .count()
    }

    /// The session `id`, when the monitor knows it.
    pub(crate) fn session(&self, id: SessionId) -> Option<&SessionInfo> {
        self.sessions.iter().find(|s| s.id == id)
    }

    /// Show `text` on the status line.
    pub(crate) fn set_status(&mut self, text: String) {
        self.status = Some(text);
    }

    /// The advice of the advisor for the question `id`.
    pub(crate) fn advice(&self, id: QuestionId) -> Option<&pent_rules::Advice> {
        self.advices.get(&id)
    }

    /// The reason of the agent for the question `id`, after a skip.
    pub(crate) fn reason(&self, id: QuestionId) -> Option<&pent_rules::AgentReason> {
        self.reasons.get(&id)
    }

    /// The events that the filters keep, from the oldest to the newest.
    pub(crate) fn events(&self) -> Vec<&Event> {
        self.events
            .iter()
            .filter(|e| self.session_filter.is_none_or(|s| e.session == s))
            .filter(|e| match self.kind_filter {
                KindFilter::All => true,
                KindFilter::Refusals => e.decided_by.is_refusal(),
            })
            .collect()
    }

    /// The events that pentd dropped for this monitor.
    pub(crate) const fn dropped(&self) -> u64 {
        self.dropped
    }

    /// The session filter of the events tab.
    pub(crate) const fn session_filter(&self) -> Option<SessionId> {
        self.session_filter
    }

    /// The kind filter of the events tab.
    pub(crate) const fn kind_filter(&self) -> KindFilter {
        self.kind_filter
    }

    /// The rules of each key, and the selected key.
    pub(crate) fn rules(&self) -> (&[KeyRules], usize) {
        (&self.rules, self.rules_selected)
    }

    // ── What changes the model ──────────────────────────────────────────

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
            Message::Skip(skip) if self.questions.iter().any(|q| q.id == skip.id) => {
                self.reasons.insert(skip.id, skip.reason);
            }
            Message::Advice(advice) if self.questions.iter().any(|q| q.id == advice.id) => {
                self.advices.insert(advice.id, advice);
            }
            _ => {}
        }
        Vec::new()
    }

    /// Take the rule files that the loop read.
    pub(crate) fn set_rules(&mut self, rules: Vec<KeyRules>) {
        self.rules = rules;
        self.rules_selected = self.rules_selected.min(self.rules.len().saturating_sub(1));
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
        self.advices.remove(&id);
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)] // a test fails on a value that it must not get
pub(crate) mod tests;
