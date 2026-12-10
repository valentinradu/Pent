//! The tests of the answers: the width and the scope of an answer, a
//! sensitive question, and the answers to a group.

use super::*;

#[test]
fn a_group_answer_sends_one_answer_with_the_target_of_the_group() {
    let mut m = model_with(vec![
        read(1, "cargo", "/h/r/a", "/h/r"),
        read(2, "cargo", "/h/s/c", "/h/s"),
        read(3, "cargo", "/h/r/b", "/h/r"),
    ]);
    // The human confirms the first selection (SEC-1).
    m.key(Key::Enter);
    // The group comes first on the screen, then the other question.
    let order: Vec<u64> = m.ordered().iter().map(|q| q.id.0).collect();
    assert_eq!(order, [1, 3, 2]);
    let group = m.selected_group().unwrap();
    assert_eq!(group.members, [QuestionId(1), QuestionId(3)]);
    // The same file in another run: the scope `remember` resolves it too.
    let mut other = read(4, "cargo", "/h/r/c", "/h/r");
    other.ask.session = SessionId(2);
    m.apply(Message::Question(other));
    assert_eq!(m.selected_group().map(|g| g.members.len()), Some(2));
    // With the scope `remember`, the group shows the question of the
    // other run, and the status counts it.
    m.key(Key::Char('s'));
    assert_eq!(
        m.selected_group().map(|g| g.members.clone()),
        Some(vec![QuestionId(1), QuestionId(3), QuestionId(4)])
    );
    let actions = m.key(Key::Char('A'));
    assert_eq!(
        actions,
        [Action::Send(Message::Answer(Answer {
            id: QuestionId(1),
            decision: Decision::Allow,
            width: MenuIndex(1),
            scope: Scope::Remember,
            source: Source::Human,
        }))]
    );
    assert_eq!(m.status(), Some("a group of 3: allow sent"));
    // A question in no group: a group answer sends nothing. Question 4
    // shows in the group, so question 2 is the fourth line.
    m.key(Key::Down);
    m.key(Key::Down);
    m.key(Key::Down);
    assert_eq!(m.selected().map(|q| q.id.0), Some(2));
    assert!(m.key(Key::Char('D')).is_empty());
    assert_eq!(m.status(), Some("the selected question is in no group"));
}

#[test]
fn a_program_group_answer_sends_an_exact_answer_for_each_question() {
    let mut m = model_with(vec![port(1, "psql", 5432), port(2, "psql", 6379)]);
    m.key(Key::Enter);
    let actions = m.key(Key::Char('D'));
    let answers: Vec<(u64, Decision, MenuIndex)> = actions
        .iter()
        .map(|a| match a {
            Action::Send(Message::Answer(a)) => (a.id.0, a.decision, a.width),
            other => panic!("not an answer: {other:?}"),
        })
        .collect();
    assert_eq!(
        answers,
        [
            (1, Decision::Deny, MenuIndex(0)),
            (2, Decision::Deny, MenuIndex(0))
        ]
    );
}

#[test]
fn an_answer_names_the_selected_width_and_scope() {
    let mut m = model_with(vec![read(1, "cargo", "/h/r/a", "/h/r")]);
    m.key(Key::Enter);
    assert_eq!(sent(&m.key(Key::Char('a'))).width, MenuIndex(0));
    m.key(Key::Right);
    m.key(Key::Right);
    assert_eq!(
        m.width_of(m.selected().unwrap()),
        1,
        "the menu has two places"
    );
    m.key(Key::Char('s'));
    let answer = sent(&m.key(Key::Char('d'))).clone();
    assert_eq!(answer.width, MenuIndex(1));
    assert_eq!(answer.scope, Scope::Remember);
    assert_eq!(answer.decision, Decision::Deny);
    assert_eq!(answer.source, Source::Human);
    // A digit picks a place, and a digit out of the menu changes
    // nothing.
    m.key(Key::Char('0'));
    assert_eq!(m.width_of(m.selected().unwrap()), 0);
    m.key(Key::Char('7'));
    assert_eq!(m.width_of(m.selected().unwrap()), 0);
    // No question, no answer.
    let mut empty = Model::default();
    assert!(empty.key(Key::Char('a')).is_empty());
}

#[test]
fn a_sensitive_question_keeps_its_exact_target() {
    let mut q = read(1, "claude", "/h/.ssh/id", "/h/.ssh");
    q.ask.class = Class::Sensitive(Sensitive::Credential);
    q.ask.menu.truncate(1);
    let mut m = model_with(vec![q]);
    m.key(Key::Enter);
    m.key(Key::Right);
    m.key(Key::Char('1'));
    assert_eq!(sent(&m.key(Key::Char('a'))).width, MenuIndex(0));
}

/// SEC-9: a group deny decides only the questions that the group
/// shows. A deny of a read also refuses a write (RU-2): when the target
/// of the group resolves an open write question, each member gets an
/// exact deny.
#[test]
fn a_group_deny_decides_only_the_questions_of_the_group() {
    let mut m = model_with(vec![
        read(1, "cargo", "/h/r/a", "/h/r"),
        read(2, "cargo", "/h/r/b", "/h/r"),
    ]);
    m.key(Key::Enter);
    // No other question: one deny with the target of the group.
    let one = m.key(Key::Char('D'));
    assert_eq!(answered(&one), [QuestionId(1)]);
    assert_eq!(sent(&one).width, MenuIndex(1));
    let mut write = read(5, "cargo", "/h/r/e", "/h/r");
    write.ask.request = Request::File {
        kind: FileKind::Write,
        path: path("/h/r/e"),
    };
    m.apply(Message::Question(write));
    m.key(Key::Enter);
    let each = m.key(Key::Char('D'));
    assert_eq!(answered(&each), [QuestionId(1), QuestionId(2)]);
    for action in &each {
        match action {
            Action::Send(Message::Answer(a)) => {
                assert_eq!((a.decision, a.width), (Decision::Deny, MenuIndex(0)));
            }
            other => panic!("not an answer: {other:?}"),
        }
    }
    // An allow of the same group still sends one answer.
    assert_eq!(answered(&m.key(Key::Char('A'))), [QuestionId(1)]);
    // A write on the path of a member: the exact deny of that member
    // resolves it too, so nothing goes, and the status says why.
    let mut write = read(6, "cargo", "/h/r/a", "/h/r");
    write.ask.request = Request::File {
        kind: FileKind::Write,
        path: path("/h/r/a"),
    };
    m.apply(Message::Question(write));
    m.key(Key::Enter);
    assert!(answered(&m.key(Key::Char('D'))).is_empty());
    assert!(
        m.status().is_some_and(|s| s.contains("outside the group")),
        "{:?}",
        m.status()
    );
}
