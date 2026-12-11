//! The keys of the user in `pent monitor`: the tabs, the moves, the menu
//! place, the scope and the filters. An answer key acts only on what the
//! human chose (SEC-1).

use pent_rules::{Decision, QuestionId, Request, Scope, SessionId};

use super::{Action, Key, KindFilter, Model, Tab};

impl Model {
    /// Take a key of the user.
    pub(crate) fn key(&mut self, key: Key) -> Vec<Action> {
        // Each key but `R` cancels a first `R`, also a key of another tab.
        if key != Key::Char('R') {
            self.disarm_accept_all();
        }
        match key {
            Key::Char('q') | Key::Esc => return vec![Action::Quit],
            Key::Tab | Key::BackTab => {
                self.tab = self.tab.next(key == Key::BackTab);
                if self.tab == Tab::Rules {
                    return vec![Action::LoadRules];
                }
                return Vec::new();
            }
            _ => {}
        }
        match self.tab {
            Tab::Questions => self.question_key(key),
            Tab::Events => {
                self.event_key(key);
                Vec::new()
            }
            Tab::Rules => {
                self.rules_key(key);
                Vec::new()
            }
        }
    }

    /// A key on the questions tab.
    ///
    /// An answer key acts only on what the human chose (SEC-1). Less than
    /// [`super::confirm::SETTLE_TIME`] after the selection changed with no
    /// key of the human, the first answer key only shows that, and Enter,
    /// `i` or the same answer key again confirms. A move key does not
    /// confirm. A group answer goes at once only when the group of the
    /// selection is the one of the last key of the human, or did not
    /// change in that time. A human who moved to a question answers it at
    /// once.
    fn question_key(&mut self, key: Key) -> Vec<Action> {
        let actions = self.question_key_inner(key);
        self.seen_group = self.selected_group().cloned();
        actions
    }

    /// [`Model::question_key`] without the record of the group.
    fn question_key_inner(&mut self, key: Key) -> Vec<Action> {
        match key {
            Key::Enter | Key::Char('i') if self.unconfirmed => {
                // Enter or `i` confirms the selection and opens the details
                // of it, so the human reads the question.
                self.unconfirmed = false;
                self.status = None;
                self.details = true;
            }
            Key::Char('a' | 'd' | 'A' | 'D' | 'r' | 'R')
                if !self.confirmed(matches!(key, Key::Char('A' | 'D'))) => {}
            // A move from a selection that the human did not confirm does
            // not confirm the new selection: the key can come just after the
            // monitor moved the selection by itself, and then it lands on a
            // question that the human did not read.
            Key::Up | Key::Char('k') => self.move_selection(false),
            Key::Down | Key::Char('j') => self.move_selection(true),
            Key::Left | Key::Char('h') => self.move_width(false),
            Key::Right | Key::Char('l' | 'w') => self.move_width(true),
            Key::Char(c @ '0'..='9') => {
                if let (Some(digit), Some(question)) = (c.to_digit(10), self.selected()) {
                    let len = question.ask.menu.len();
                    let id = question.id;
                    if usize::try_from(digit).is_ok_and(|d| d < len) {
                        self.widths
                            .insert(id, u16::try_from(digit).unwrap_or_default());
                    }
                }
            }
            Key::Char('s') => {
                self.scope = match self.scope {
                    Scope::Run => Scope::Remember,
                    Scope::Remember => Scope::RememberHere,
                    Scope::RememberHere => Scope::Run,
                };
                self.refresh_groups();
            }
            Key::Enter | Key::Char('i') => self.details = !self.details,
            Key::Char(' ') => return self.open_selected(),
            Key::Char('a') => return self.answer(Decision::Allow),
            Key::Char('d') => return self.answer(Decision::Deny),
            Key::Char('A') => return self.answer_group(Decision::Allow),
            Key::Char('D') => return self.answer_group(Decision::Deny),
            Key::Char('r') => return self.accept_recommendation(),
            Key::Char('R') => return self.accept_all(),
            _ => {}
        }
        Vec::new()
    }

    /// Open the file of the selected question in the editor. A question
    /// about a domain, a socket or a port names no file.
    fn open_selected(&mut self) -> Vec<Action> {
        let path = match self.selected().map(|q| &q.ask.request) {
            Some(Request::File { path, .. }) => path.as_path().to_path_buf(),
            Some(_) => {
                self.status = Some("this request names no file".to_string());
                return Vec::new();
            }
            None => return Vec::new(),
        };
        vec![Action::Open(path)]
    }

    /// Select the next question, or the previous one.
    fn move_selection(&mut self, down: bool) {
        let ids: Vec<QuestionId> = self.ordered().iter().map(|q| q.id).collect();
        let Some(current) = self
            .selected
            .and_then(|id| ids.iter().position(|i| *i == id))
        else {
            self.selected = ids.first().copied();
            return;
        };
        let next = if down {
            current.saturating_add(1).min(ids.len().saturating_sub(1))
        } else {
            current.saturating_sub(1)
        };
        self.selected = ids.get(next).copied();
    }

    /// Select a wider place in the menu, or a narrower one.
    fn move_width(&mut self, wider: bool) {
        let Some(question) = self.selected() else {
            return;
        };
        let last = u16::try_from(question.ask.menu.len().saturating_sub(1)).unwrap_or(0);
        let id = question.id;
        let now = self.width_of(question);
        let next = if wider {
            now.saturating_add(1).min(last)
        } else {
            now.saturating_sub(1)
        };
        self.widths.insert(id, next);
    }

    /// A key on the events tab: `f` steps through the sessions, `r` shows
    /// only the refusals or each event.
    fn event_key(&mut self, key: Key) {
        match key {
            Key::Char('f') => {
                let ids: Vec<SessionId> = self.sessions.iter().map(|s| s.id).collect();
                self.session_filter = match self.session_filter {
                    None => ids.first().copied(),
                    Some(now) => ids
                        .iter()
                        .position(|i| *i == now)
                        .and_then(|p| ids.get(p.saturating_add(1)))
                        .copied(),
                };
            }
            Key::Char('r') => {
                self.kind_filter = match self.kind_filter {
                    KindFilter::All => KindFilter::Refusals,
                    KindFilter::Refusals => KindFilter::All,
                };
            }
            _ => {}
        }
    }

    /// A key on the rules tab: select another key.
    fn rules_key(&mut self, key: Key) {
        match key {
            Key::Up | Key::Char('k') => self.rules_selected = self.rules_selected.saturating_sub(1),
            Key::Down | Key::Char('j') => {
                self.rules_selected = self
                    .rules_selected
                    .saturating_add(1)
                    .min(self.rules.len().saturating_sub(1));
            }
            _ => {}
        }
    }
}
