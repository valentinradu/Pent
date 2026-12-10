//! The recent decisions of each program of a run: the earlier accesses in
//! the context of a question.

use pent_rules::{Decision, Earlier, Request};

/// The most programs that [`Recent`] keeps.
pub(super) const MAX_PROGRAMS: usize = 64;

/// The recent decisions of each program of a run, for the context of a
/// question. Each program keeps its own newest decisions, so a busy program
/// does not push out the decisions of another one.
#[derive(Default)]
pub(super) struct Recent {
    /// The newest decisions of each program, oldest first, at most
    /// [`pent_rules::MAX_EARLIER`] for each one.
    pub(super) by_program: std::collections::HashMap<String, std::collections::VecDeque<Earlier>>,
    /// The programs in the order of their last decision. Above
    /// [`MAX_PROGRAMS`], the program with the oldest last decision goes, so
    /// a program that stays busy keeps its history.
    pub(super) order: std::collections::VecDeque<String>,
}

impl Recent {
    /// Keep the decision `decision` of `request` for `program`. A repeat
    /// of the newest decision of the program adds nothing.
    pub(super) fn record(&mut self, program: &str, request: &Request, decision: Decision) {
        if let Some(list) = self.by_program.get_mut(program) {
            if let Some(place) = self.order.iter().position(|p| p == program) {
                if let Some(name) = self.order.remove(place) {
                    self.order.push_back(name);
                }
            }
            if list
                .back()
                .is_some_and(|e| e.request == *request && e.decision == decision)
            {
                return;
            }
            if list.len() >= pent_rules::MAX_EARLIER {
                list.pop_front();
            }
            list.push_back(Earlier {
                request: request.clone(),
                decision,
            });
            return;
        }
        if self.order.len() >= MAX_PROGRAMS {
            if let Some(oldest) = self.order.pop_front() {
                self.by_program.remove(&oldest);
            }
        }
        self.order.push_back(program.to_string());
        self.by_program.insert(
            program.to_string(),
            std::collections::VecDeque::from([Earlier {
                request: request.clone(),
                decision,
            }]),
        );
    }

    /// The earlier decisions of `program`, oldest first.
    pub(super) fn of(&self, program: &str) -> Vec<Earlier> {
        self.by_program
            .get(program)
            .map(|list| list.iter().cloned().collect())
            .unwrap_or_default()
    }
}
