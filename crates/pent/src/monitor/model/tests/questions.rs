//! The tests of the list of the questions: the order by key, the moves,
//! the verdicts, the questions that go, and the cover count.

use super::*;

#[test]
fn the_questions_are_grouped_by_key_in_the_order_of_the_asks() {
    let m = model_with(vec![
        read(1, "claude", "/h/a/1", "/h/a"),
        read(2, "psql", "/h/b/2", "/h/b"),
        read(3, "claude", "/h/a/3", "/h/a"),
    ]);
    let groups: Vec<(String, Vec<u64>)> = m
        .by_key()
        .iter()
        .map(|(k, rows)| {
            let ids = rows
                .iter()
                .filter_map(|r| match r {
                    Row::Question(q, _) => Some(q.id.0),
                    Row::Group(_) => None,
                })
                .collect();
            (k.to_string(), ids)
        })
        .collect();
    assert_eq!(
        groups,
        [
            ("claude".to_string(), vec![1, 3]),
            ("psql".to_string(), vec![2])
        ]
    );
    // The first question is selected, and the keys follow the screen.
    assert_eq!(m.selected().map(|q| q.id.0), Some(1));
    let mut m = m;
    m.key(Key::Down);
    assert_eq!(m.selected().map(|q| q.id.0), Some(3));
    m.key(Key::Down);
    assert_eq!(m.selected().map(|q| q.id.0), Some(2));
    m.key(Key::Down);
    assert_eq!(m.selected().map(|q| q.id.0), Some(2), "the end stays");
    m.key(Key::Up);
    assert_eq!(m.selected().map(|q| q.id.0), Some(3));
}

#[test]
fn a_verdict_removes_its_question_and_selects_the_next_one() {
    let mut m = model_with(vec![
        read(1, "cargo", "/h/r/a", "/h/r"),
        read(2, "cargo", "/h/r/b", "/h/r"),
        read(3, "cargo", "/h/r/c", "/h/r"),
    ]);
    m.key(Key::Down);
    m.apply(verdict(2, Scope::Run));
    assert_eq!(m.selected().map(|q| q.id.0), Some(3));
    assert_eq!(m.open(), 2);
    assert!(m
        .status()
        .is_some_and(|s| s.contains("allow localhost 1 (this run)")));
    m.apply(verdict(3, Scope::Run));
    assert_eq!(m.selected().map(|q| q.id.0), Some(1), "the one before");
    m.apply(verdict(1, Scope::Run));
    assert!(m.selected().is_none());
}

#[test]
fn a_gone_or_unknown_question_leaves_the_screen() {
    let mut m = model_with(vec![
        read(1, "cargo", "/h/r/a", "/h/r"),
        read(2, "cargo", "/h/r/b", "/h/r"),
    ]);
    m.apply(Message::Gone(QuestionId(1)));
    assert_eq!(m.open(), 1);
    assert_eq!(m.selected().map(|q| q.id.0), Some(2));
    m.apply(Message::Rejected(Rejected {
        id: Some(QuestionId(2)),
        reason: RejectReason::UnknownQuestion,
    }));
    assert_eq!(m.open(), 0);
    // Another refusal keeps the question.
    let mut m = model_with(vec![read(3, "cargo", "/h/r/c", "/h/r")]);
    m.apply(Message::Rejected(Rejected {
        id: Some(QuestionId(3)),
        reason: RejectReason::BadWidth,
    }));
    assert_eq!(m.open(), 1);
}

#[test]
fn the_cover_count_follows_the_width() {
    let mut m = model_with(vec![
        read(1, "cargo", "/h/r/a", "/h/r"),
        read(2, "cargo", "/h/r/b", "/h/r"),
        read(3, "node", "/h/r/c", "/h/r"),
    ]);
    assert_eq!(m.covered(Decision::Allow), 1);
    m.key(Key::Right);
    // The subtree covers the two questions of `cargo`, not the one of
    // `node`.
    assert_eq!(m.covered(Decision::Allow), 2);

    // With the scope `run`, a question of another run of `cargo` does
    // not count; with `remember`, it does.
    let mut other = read(4, "cargo", "/h/r/d", "/h/r");
    other.ask.session = SessionId(9);
    m.apply(Message::Question(other));
    assert_eq!(m.covered(Decision::Allow), 2);
    m.key(Key::Char('s'));
    assert_eq!(m.covered(Decision::Allow), 3);

    // A deny of a read also resolves a write question; an allow does
    // not.
    let mut write = read(5, "cargo", "/h/r/e", "/h/r");
    write.ask.request = Request::File {
        kind: FileKind::Write,
        path: path("/h/r/e"),
    };
    m.apply(Message::Question(write));
    assert_eq!(m.covered(Decision::Allow), 3);
    assert_eq!(m.covered(Decision::Deny), 4);
}

#[test]
fn a_refusal_of_pentd_shows_in_the_status() {
    let mut m = Model::default();
    m.apply(Message::Rejected(Rejected {
        id: Some(QuestionId(0)),
        reason: RejectReason::BadWidth,
    }));
    assert_eq!(
        m.status(),
        Some("222222: the width is not in the menu of the question, or it does not fit")
    );
}
