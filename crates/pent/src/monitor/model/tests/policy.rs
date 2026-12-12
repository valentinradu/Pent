//! The questions about project policies in the monitor: the panel, the
//! keys `S` and `d`, and the guard of SEC-1.

use pent_rules::{PolicyAnswer, PolicyAsk, PolicyChoice, PolicyQuestion};

use super::*;

const OLD: &str = "version = 2\n[files]\ndeny.read = [\"./.env\"]\n[network]\ndefault = \"ask\"\n";
const NEW: &str = "version = 2\n[files]\ndeny.read = [\"./.env\", \"./secrets/**\"]\n";

fn policy(id: u64, text: &str, verified: Option<&str>) -> PolicyQuestion {
    PolicyQuestion {
        id: QuestionId(id),
        session: SessionId(1),
        key: "cargo".parse().unwrap(),
        ask: PolicyAsk {
            folder: path("/h/app"),
            text: text.to_string(),
            verified: verified.map(str::to_string),
            problem: "the file changed".to_string(),
        },
    }
}

/// A model with a stopped clock and the policy question `q`.
fn with_policy(q: PolicyQuestion) -> Model {
    let mut m = model_with(vec![]);
    m.apply(Message::PolicyQuestion(q));
    m
}

#[test]
fn a_policy_shows_its_lines_and_marks_a_removed_restriction() {
    let m = with_policy(policy(5, NEW, Some(OLD)));
    let view = m.policies().first().unwrap();
    assert!(view.valid);
    let text = |mark: Mark| -> Vec<&str> {
        view.lines
            .iter()
            .filter(|(m, _)| *m == mark)
            .map(|(_, t)| t.as_str())
            .collect()
    };
    assert!(text(Mark::Plain)
        .iter()
        .any(|l| l.contains("/h/app/secrets/**")));
    let removes = text(Mark::Removes);
    assert_eq!(removes.len(), 1, "{removes:?}");
    assert!(removes
        .iter()
        .all(|l| l.starts_with("REMOVES a restriction")));
    assert!(text(Mark::Adds).iter().any(|l| l.contains("secrets")));
    assert_eq!(m.open(), 0);
}

#[test]
fn s_signs_and_d_declines_after_a_confirmation() {
    let mut m = with_policy(policy(5, NEW, None));
    // The policy came with no key of the human: the first key only says so.
    assert!(m.key(Key::Char('S')).is_empty());
    assert!(m
        .status()
        .is_some_and(|s| s.contains("press the key again")));
    match m.key(Key::Char('S')).as_slice() {
        [Action::SignPolicy(q)] => assert_eq!(q.id, QuestionId(5)),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        m.key(Key::Char('d')),
        vec![Action::Send(Message::PolicyAnswer(PolicyAnswer {
            id: QuestionId(5),
            choice: PolicyChoice::Verified,
        }))]
    );
    // The answer keys of the requests do nothing while the policy waits.
    assert!(m.key(Key::Char('a')).is_empty());
    assert!(m.status().is_some_and(|s| s.contains("S or d")));
    // After the settle time, a key acts at once.
    let mut later = with_policy(policy(6, NEW, None));
    later.set_now(std::time::Instant::now() + std::time::Duration::from_secs(5));
    assert!(matches!(
        later.key(Key::Char('S')).as_slice(),
        [Action::SignPolicy(_)]
    ));
}

#[test]
fn a_policy_that_is_not_valid_cannot_be_signed() {
    let mut m = with_policy(policy(
        5,
        "version = 2\n[files]\nallow.read = [\"/\"]\n",
        None,
    ));
    m.set_now(std::time::Instant::now() + std::time::Duration::from_secs(5));
    assert!(!m.policies().first().unwrap().valid);
    assert!(m.key(Key::Char('S')).is_empty());
    assert!(matches!(
        m.key(Key::Char('d')).as_slice(),
        [Action::Send(_)]
    ));
}

#[test]
fn an_answer_or_the_end_of_the_run_removes_the_policy() {
    let mut m = with_policy(policy(5, NEW, None));
    m.apply(Message::PolicyQuestion(policy(6, NEW, None)));
    assert_eq!(m.policies().len(), 2);
    m.apply(Message::PolicyAnswer(PolicyAnswer {
        id: QuestionId(5),
        choice: PolicyChoice::Signed,
    }));
    assert!(m.status().is_some_and(|s| s.contains("signed")));
    // The next policy takes the place: it needs a confirmation again.
    assert!(m.key(Key::Char('d')).is_empty());
    m.apply(Message::Gone(QuestionId(6)));
    assert!(m.policies().is_empty());
}
