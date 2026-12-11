//! The tests of SEC-1: an answer key acts only on the question and the
//! group that the human saw.

use super::*;

/// SEC-1 (`docs/audit/security-10.1.md`): the program can end its own
/// question at a time that it chooses (`pent deny` on `agent.sock`).
/// The human reads the selected question and presses `a`. When the
/// question goes just before the key, the key must not answer another
/// question that the human did not read: here a sensitive one. The key
/// shows that the selection changed, and the same key again answers.
#[test]
fn a_key_after_the_selected_question_goes_answers_no_other_question() {
    let mut secret = read(2, "claude", "/h/.ssh/id_ed25519", "/h/.ssh");
    secret.ask.class = Class::Sensitive(Sensitive::Credential);
    secret.ask.menu.truncate(1);
    let mut m = model_with(vec![read(1, "claude", "/h/r/a", "/h/r"), secret]);
    // The human confirms the first question and sets the scope.
    m.key(Key::Enter);
    m.key(Key::Char('s'));
    assert_eq!(m.selected().map(|q| q.id.0), Some(1));
    // The deny of the agent reaches the monitor as a verdict.
    m.apply(verdict(1, Scope::Run));
    let sent = answered(&m.key(Key::Char('a')));
    assert!(
        !sent.contains(&QuestionId(2)),
        "the key for question 1 allowed question 2 with the scope {:?}",
        m.scope()
    );
    assert!(
        m.status()
            .is_some_and(|s| s.contains("the selection changed")),
        "{:?}",
        m.status()
    );
    // The human saw question 2 and presses the key again.
    assert_eq!(answered(&m.key(Key::Char('a'))), [QuestionId(2)]);
}

/// SEC-1: a first question that the monitor selects by itself needs a
/// key of the human. Enter or `i` confirms it and opens its details. A
/// move from it does not confirm the new selection, and a human who
/// moved from a confirmed question answers at once.
#[test]
fn a_selection_that_the_human_did_not_make_needs_a_confirmation() {
    let mut m = model_with(vec![read(1, "cargo", "/h/r/a", "/h/r")]);
    assert!(answered(&m.key(Key::Char('d'))).is_empty());
    assert_eq!(answered(&m.key(Key::Char('d'))), [QuestionId(1)]);
    // Enter and `i` confirm and open the details.
    for key in [Key::Enter, Key::Char('i')] {
        let mut m = model_with(vec![read(1, "cargo", "/h/r/a", "/h/r")]);
        m.key(key);
        assert!(m.details(), "{key:?}");
        assert_eq!(answered(&m.key(Key::Char('a'))), [QuestionId(1)]);
    }
    // A move from an unconfirmed selection moves, but the new selection
    // still needs a confirmation.
    let two = || {
        model_with(vec![
            read(1, "cargo", "/h/r/a", "/h/r"),
            read(2, "node", "/h/s/b", "/h/s"),
        ])
    };
    let mut m = two();
    m.key(Key::Down);
    assert_eq!(m.selected().map(|q| q.id.0), Some(2));
    assert!(answered(&m.key(Key::Char('a'))).is_empty());
    assert_eq!(answered(&m.key(Key::Char('a'))), [QuestionId(2)]);
    // A move from a confirmed selection answers at once.
    let mut m = two();
    m.key(Key::Enter);
    m.key(Key::Down);
    assert_eq!(answered(&m.key(Key::Char('a'))), [QuestionId(2)]);
    // pentd sends the selected question again with another menu: the
    // place that the human chose can name another target.
    let mut m = model_with(vec![read(1, "cargo", "/h/r/a", "/h/r")]);
    m.key(Key::Enter);
    m.apply(Message::Question(read(1, "cargo", "/h/r/a", "/h")));
    assert!(answered(&m.key(Key::Char('a'))).is_empty());
    // The same question again with the same content changes nothing.
    let mut m = model_with(vec![read(1, "cargo", "/h/r/a", "/h/r")]);
    m.key(Key::Enter);
    m.apply(Message::Question(read(1, "cargo", "/h/r/a", "/h/r")));
    assert_eq!(answered(&m.key(Key::Char('a'))), [QuestionId(1)]);
}

/// SEC-1: a group answer goes only for the group that the screen showed
/// at the last key of the human. A new question in the group changes
/// its members, and the key shows that first.
#[test]
fn a_group_answer_needs_the_group_of_the_last_key() {
    let mut m = model_with(vec![
        read(1, "cargo", "/h/r/a", "/h/r"),
        read(2, "cargo", "/h/r/b", "/h/r"),
    ]);
    m.key(Key::Enter);
    m.apply(Message::Question(read(3, "cargo", "/h/r/c", "/h/r")));
    assert_eq!(m.selected_group().map(|g| g.members.len()), Some(3));
    assert!(answered(&m.key(Key::Char('A'))).is_empty());
    assert!(
        m.status().is_some_and(|s| s.contains("the group changed")),
        "{:?}",
        m.status()
    );
    assert_eq!(answered(&m.key(Key::Char('A'))), [QuestionId(1)]);
    // A single answer does not depend on the group.
    m.apply(Message::Question(read(4, "cargo", "/h/r/d", "/h/r")));
    assert_eq!(answered(&m.key(Key::Char('a'))), [QuestionId(1)]);
}

/// SEC-1: the selected question goes at the same moment as a move key
/// of the human. The monitor selects the next question by itself, and
/// the move key takes the selection one place further, to a question
/// that the human did not read. The answer key must not answer it.
#[test]
fn a_move_just_after_the_selection_moved_by_itself_confirms_nothing() {
    let mut secret = read(3, "claude", "/h/.ssh/id_ed25519", "/h/.ssh");
    secret.ask.class = Class::Sensitive(Sensitive::Credential);
    secret.ask.menu.truncate(1);
    let mut m = model_with(vec![
        read(1, "cargo", "/h/r/a", "/h/r"),
        read(2, "node", "/h/s/b", "/h/s"),
        secret,
    ]);
    m.key(Key::Enter);
    // The human presses `j` to go to question 2, but question 1 goes
    // first: the monitor selects 2, and the key moves on to 3.
    m.apply(verdict(1, Scope::Run));
    m.key(Key::Down);
    assert_eq!(m.selected().map(|q| q.id.0), Some(3));
    assert!(answered(&m.key(Key::Char('a'))).is_empty());
}

/// SEC-1 with the settle time: a change that stayed on the screen for
/// [`crate::monitor::model::confirm::SETTLE_TIME`] was there to see, so the first key
/// answers. This holds for the first question, for a question that took
/// the place of an answered one, and for a new group.
#[test]
fn a_change_that_stayed_on_the_screen_needs_no_confirmation() {
    let settled = |m: &mut Model| {
        let later = m.now() + crate::monitor::model::confirm::SETTLE_TIME;
        m.set_now(later);
    };
    let mut m = model_with(vec![read(1, "cargo", "/h/r/a", "/h/r")]);
    settled(&mut m);
    assert_eq!(answered(&m.key(Key::Char('a'))), [QuestionId(1)]);
    let mut m = model_with(vec![
        read(1, "cargo", "/h/r/a", "/h/r"),
        read(2, "node", "/h/s/b", "/h/s"),
    ]);
    m.key(Key::Enter);
    m.apply(verdict(1, Scope::Run));
    settled(&mut m);
    assert_eq!(answered(&m.key(Key::Char('a'))), [QuestionId(2)]);
    let mut m = model_with(vec![read(1, "cargo", "/h/r/a", "/h/r")]);
    m.key(Key::Enter);
    m.apply(Message::Question(read(2, "cargo", "/h/r/b", "/h/r")));
    settled(&mut m);
    assert_eq!(answered(&m.key(Key::Char('A'))), [QuestionId(1)]);
}

/// SEC-1: pentd sends the selected question again when its facts come
/// (the process chain, the directory). The facts change nothing that
/// the answer allows, so the key answers at once.
#[test]
fn new_facts_of_the_selected_question_need_no_confirmation() {
    let mut m = model_with(vec![read(1, "cargo", "/h/r/a", "/h/r")]);
    m.key(Key::Enter);
    let mut again = read(1, "cargo", "/h/r/a", "/h/r");
    again.ask.context = pent_rules::Context::new(Vec::new(), Some("/h/r".to_string()), Vec::new());
    again.ask.asked = Timestamp(1_795_348_801_000);
    m.apply(Message::Question(again));
    assert_eq!(answered(&m.key(Key::Char('a'))), [QuestionId(1)]);
}

/// SEC-1: the screen shows nothing while the editor of `space` runs. A
/// question that takes the place of the selected one in that time needs a
/// confirmation after the editor, also when it came long before.
#[test]
fn a_change_while_the_editor_ran_needs_a_confirmation() {
    let mut m = model_with(vec![
        read(1, "cargo", "/h/r/a", "/h/r"),
        read(2, "node", "/h/s/b", "/h/s"),
    ]);
    m.key(Key::Enter);
    m.apply(verdict(1, Scope::Run));
    let later = m.now() + crate::monitor::model::confirm::SETTLE_TIME * 4;
    m.set_now(later);
    m.editor_closed();
    assert!(answered(&m.key(Key::Char('a'))).is_empty());
    assert!(
        m.status()
            .is_some_and(|s| s.contains("the selection changed")),
        "{:?}",
        m.status()
    );
    assert_eq!(answered(&m.key(Key::Char('a'))), [QuestionId(2)]);
    // With no change, the key after the editor answers.
    let mut m = model_with(vec![read(1, "cargo", "/h/r/a", "/h/r")]);
    m.key(Key::Enter);
    m.editor_closed();
    assert_eq!(answered(&m.key(Key::Char('a'))), [QuestionId(1)]);
}
