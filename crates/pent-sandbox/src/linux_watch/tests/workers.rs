//! The tests of the worker pools of the supervisor.

use super::*;

/// The questions and the connections have their own slots: a full
/// pool of questions leaves each slot of the connections free, and a
/// slot goes back when its worker ends.
#[test]
fn the_questions_never_take_the_slots_of_the_connections() {
    let slots = WorkerSlots::default();
    let questions: Vec<Slot> = (0..MAX_QUESTION_WORKERS)
        .filter_map(|_| slots.take(Pool::Question))
        .collect();
    assert_eq!(questions.len(), MAX_QUESTION_WORKERS);
    assert!(slots.take(Pool::Question).is_none(), "the pool has a limit");
    let connects: Vec<Slot> = (0..MAX_CONNECT_WORKERS)
        .filter_map(|_| slots.take(Pool::Connect))
        .collect();
    assert_eq!(connects.len(), MAX_CONNECT_WORKERS);
    assert!(slots.take(Pool::Connect).is_none());
    drop(questions);
    assert!(slots.take(Pool::Question).is_some(), "a slot goes back");
}
