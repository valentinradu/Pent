//! The tests of `r` and `R`: the keys that accept a recommendation of
//! the advisor.

use super::*;

/// An advice of the model for the question `id`.
fn advice(id: u64, decision: Decision) -> Message {
    Message::Advice(pent_rules::Advice {
        id: QuestionId(id),
        note: pent_rules::AdvisorNote::try_from("a note".to_string()).unwrap(),
        recommendation: Some(decision),
    })
}

/// Move the clock of `m` past the settle time.
fn settle(m: &mut Model) {
    let later = m.now() + crate::monitor::model::confirm::SETTLE_TIME;
    m.set_now(later);
}

/// The program can start a new advice just before the key (`pent skip`
/// with a new reason). A recommendation of the selected question that
/// changed less than the settle time ago thus makes `r` only say so; the
/// next `r` answers. This also holds after the editor: the screen
/// showed nothing while it ran.
#[test]
fn r_just_after_a_new_recommendation_needs_a_second_key() {
    let mut m = model_with(vec![read(1, "cargo", "/h/r/a", "/h/r")]);
    m.key(Key::Enter);
    m.apply(advice(1, Decision::Deny));
    settle(&mut m);
    m.apply(advice(1, Decision::Allow));
    assert!(answered(&m.key(Key::Char('r'))).is_empty());
    assert!(
        m.status()
            .is_some_and(|s| s.contains("the recommendation changed")),
        "{:?}",
        m.status()
    );
    assert_eq!(sent(&m.key(Key::Char('r'))).decision, Decision::Allow);
    // The same advice again is no change.
    let mut m = model_with(vec![read(1, "cargo", "/h/r/a", "/h/r")]);
    m.key(Key::Enter);
    m.apply(advice(1, Decision::Deny));
    settle(&mut m);
    m.apply(advice(1, Decision::Deny));
    assert_eq!(answered(&m.key(Key::Char('r'))), [QuestionId(1)]);
    // A change while the editor ran counts when the editor ends.
    let mut m = model_with(vec![read(1, "cargo", "/h/r/a", "/h/r")]);
    m.key(Key::Enter);
    m.apply(advice(1, Decision::Allow));
    settle(&mut m);
    m.editor_closed();
    assert!(answered(&m.key(Key::Char('r'))).is_empty());
    assert_eq!(answered(&m.key(Key::Char('r'))), [QuestionId(1)]);
}

/// `r` answers the selected question as the model recommends, with the
/// selected width; with no recommendation it sends nothing.
#[test]
fn r_accepts_the_recommendation_of_the_selected_request() {
    let mut m = model_with(vec![read(1, "cargo", "/h/r/a", "/h/r")]);
    m.key(Key::Enter);
    assert!(answered(&m.key(Key::Char('r'))).is_empty());
    m.apply(advice(1, Decision::Deny));
    settle(&mut m);
    m.key(Key::Right);
    let actions = m.key(Key::Char('r'));
    let answer = sent(&actions);
    assert_eq!(
        (answer.id, answer.decision, answer.width.0),
        (QuestionId(1), Decision::Deny, 1)
    );
}

/// `R` twice answers each normal question with a recommendation, with
/// its exact target; a sensitive question stays for the human. A new
/// advice between the two keys only shows the new count.
#[test]
fn r_twice_accepts_each_recommendation_and_skips_a_sensitive_request() {
    let mut secret = read(3, "cargo", "/h/.ssh/id", "/h/.ssh");
    secret.ask.class = Class::Sensitive(Sensitive::Credential);
    secret.ask.menu.truncate(1);
    let mut m = model_with(vec![
        read(1, "cargo", "/h/r/a", "/h/r"),
        read(2, "node", "/h/s/b", "/h/s"),
        secret,
    ]);
    m.key(Key::Enter);
    m.apply(advice(1, Decision::Allow));
    m.apply(advice(3, Decision::Allow));
    assert!(m.key(Key::Char('R')).is_empty());
    assert!(
        m.status().is_some_and(|s| s.contains("1 allow, 0 deny")),
        "{:?}",
        m.status()
    );
    // A new advice changes the set: the second key only shows it.
    m.apply(advice(2, Decision::Deny));
    assert!(m.key(Key::Char('R')).is_empty());
    assert!(
        m.status().is_some_and(|s| s.contains("1 allow, 1 deny")),
        "{:?}",
        m.status()
    );
    // Another key cancels the first R.
    m.key(Key::Down);
    m.key(Key::Up);
    assert!(m.key(Key::Char('R')).is_empty());
    let actions = m.key(Key::Char('R'));
    let mut ids = answered(&actions);
    ids.sort_unstable_by_key(|id| id.0);
    assert_eq!(ids, [QuestionId(1), QuestionId(2)]);
    for action in &actions {
        if let Action::Send(Message::Answer(a)) = action {
            assert_eq!(a.width.0, 0, "not the exact target: {a:?}");
        }
    }
}

/// A deny of `read P` also refuses `write P` (RU-2). So a bulk answer
/// leaves out a recommendation whose exact answer decides another open
/// question: the human answers it.
#[test]
fn a_bulk_answer_leaves_out_an_answer_that_decides_another_request() {
    let mut write = read(2, "cargo", "/h/r/a", "/h/r");
    write.ask.request = Request::File {
        kind: FileKind::Write,
        path: path("/h/r/a"),
    };
    write.ask.menu = vec![Target::File {
        kind: FileKind::Write,
        width: PathWidth::Exact(path("/h/r/a")),
    }];
    let mut m = model_with(vec![read(1, "cargo", "/h/r/a", "/h/r"), write]);
    m.key(Key::Enter);
    m.apply(advice(1, Decision::Deny));
    m.apply(advice(2, Decision::Deny));
    m.key(Key::Char('R'));
    assert_eq!(answered(&m.key(Key::Char('R'))), [QuestionId(2)]);
}

/// Any key between the two `R` cancels the first one, also the keys that
/// change the tab and the keys of another tab.
#[test]
fn a_key_of_another_tab_between_the_two_r_cancels_them() {
    let mut m = model_with(vec![read(1, "cargo", "/h/r/a", "/h/r")]);
    m.key(Key::Enter);
    m.apply(advice(1, Decision::Allow));
    settle(&mut m);
    assert!(m.key(Key::Char('R')).is_empty());
    m.key(Key::Tab);
    m.key(Key::Down);
    m.key(Key::BackTab);
    assert!(answered(&m.key(Key::Char('R'))).is_empty());
    // The `R` after the cancel is a first `R` again: the next one sends.
    assert_eq!(answered(&m.key(Key::Char('R'))), [QuestionId(1)]);
}
