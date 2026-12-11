//! The guard of the answer keys (SEC-1): an answer key acts only on the
//! question and the group that the human had time to see.
//!
//! A program can end or change its own question at a time that it
//! chooses, so that the next key of the human lands on another question.
//! A change of the selection or of its group with no key of the human
//! thus makes the next answer key a confirmation, but only for
//! [`SETTLE_TIME`]: a change that stayed on the screen longer was there to
//! see. A new fact of the selected question (the process chain, the
//! directory) changes nothing that the answer allows, so it is no change.

use std::time::{Duration, Instant};

use pent_rules::Question;

use super::Model;

/// How long a change of the selection makes the next answer key a
/// confirmation.
pub(super) const SETTLE_TIME: Duration = Duration::from_millis(1500);

impl Model {
    /// The time now. A test can fix it.
    pub(super) fn now(&self) -> Instant {
        #[cfg(test)]
        if let Some(now) = self.fixed_now {
            return now;
        }
        Instant::now()
    }

    /// Fix the time of the model, for a test.
    #[cfg(test)]
    pub(crate) fn set_now(&mut self, now: Instant) {
        self.fixed_now = Some(now);
    }

    /// Note a change of the selection or of its group with no key of the
    /// human.
    pub(super) fn mark_changed(&mut self) {
        self.changed_at = Some(self.now());
    }

    /// The editor gave the terminal back. The screen showed nothing while
    /// the editor ran, so a change in that time was not there to see: it
    /// counts as a change now.
    pub(crate) fn editor_closed(&mut self) {
        self.mark_changed();
        let now = self.now();
        if let Some((_, at)) = self.advice_changed.as_mut() {
            *at = now;
        }
    }

    /// Return true if the last change came less than [`SETTLE_TIME`] ago.
    fn changed_recently(&self) -> bool {
        self.changed_at
            .is_some_and(|at| self.now().saturating_duration_since(at) < SETTLE_TIME)
    }

    /// Return true if an answer key may answer now. Else the key shows why
    /// not, and the same key again answers.
    pub(super) fn confirmed(&mut self, group: bool) -> bool {
        if self.selected.is_none() {
            return true;
        }
        let recent = self.changed_recently();
        if self.unconfirmed {
            self.unconfirmed = false;
            if recent {
                self.status = Some(
                    "the selection changed: check the request, then press the key again"
                        .to_string(),
                );
                return false;
            }
        }
        if group && recent && self.selected_group() != self.seen_group.as_ref() {
            self.status =
                Some("the group changed: check the group, then press the key again".to_string());
            return false;
        }
        true
    }
}

/// Return true if an answer to `a` allows the same as an answer to `b`:
/// the same run, key, program, access, class and menu. The facts and the
/// times do not count.
pub(super) fn same_answer(a: &Question, b: &Question) -> bool {
    let (a, b) = (&a.ask, &b.ask);
    a.session == b.session
        && a.key == b.key
        && a.program == b.program
        && a.request == b.request
        && a.class == b.class
        && a.menu == b.menu
}
