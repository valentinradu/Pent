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
mod apply;
mod confirm;
mod keys;
mod policy;

pub(crate) use policy::{Mark, PolicyView};

use std::collections::{HashMap, VecDeque};

use pent_rules::{
    Decision, Event, Message, Question, QuestionId, Rule, RuleKey, Scope, SessionId, SessionInfo,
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
    /// Sign the text of this project policy with the key of the user, and
    /// then send the answer `Signed`.
    SignPolicy(Box<pent_rules::PolicyQuestion>),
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

/// A policy file for the rules tab: the global policy, or the project
/// policy of a session, in plain words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PolicyFile {
    /// The name of the file, with its trust for a project policy.
    pub(crate) name: String,
    /// The lines in plain words, or the text of the error.
    pub(crate) lines: Result<Vec<String>, String>,
}

/// The state of the screen.
#[derive(Debug)]
pub(crate) struct Model {
    questions: Vec<Question>,
    /// The selected place in the menu of each question.
    widths: HashMap<QuestionId, u16>,
    /// The reason of the agent for each question that it justified. It is
    /// untrusted.
    reasons: HashMap<QuestionId, pent_rules::AgentReason>,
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
    /// The policy files after the keys in the rules tab.
    policy_files: Vec<PolicyFile>,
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
    /// The open questions about project policies (see [`policy`]).
    policies: Vec<PolicyView>,
    /// True when the first policy question came with no key of the human.
    policy_unconfirmed: bool,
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
            policy_files: Vec::new(),
            rules_selected: 0,
            home: None,
            groups: Vec::new(),
            status: None,
            unconfirmed: false,
            seen_group: None,
            changed_at: None,
            policies: Vec::new(),
            policy_unconfirmed: false,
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

    /// The reason of the agent for the question `id`, after a justification.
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

    /// The policy files of the rules tab. The selection of
    /// [`Model::rules`] goes on in this list after the keys.
    pub(crate) fn policy_files(&self) -> &[PolicyFile] {
        &self.policy_files
    }

    /// The workspace of each live session, one time each, for the project
    /// policies of the rules tab.
    pub(crate) fn workspaces(&self) -> Vec<std::path::PathBuf> {
        let mut list: Vec<std::path::PathBuf> = Vec::new();
        for session in self.sessions.iter().filter(|s| s.live) {
            if let Some(ws) = &session.workspace {
                let ws = ws.as_path().to_path_buf();
                if !list.contains(&ws) {
                    list.push(ws);
                }
            }
        }
        list
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)] // a test fails on a value that it must not get
pub(crate) mod tests;
