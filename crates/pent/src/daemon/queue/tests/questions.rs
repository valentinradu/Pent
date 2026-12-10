//! The tests of the questions in the queue: the numbers, the context, the
//! limit of one session, and the questions of an ended session.

use super::*;

#[test]
fn a_question_can_lose_its_context_in_the_queue() {
    let mut q = Queue::default();
    let mut ask = read("/home/u/a");
    ask.context = pent_rules::Context::new(Vec::new(), Some("/w".into()), Vec::new());
    let (a, _) = q.ask(S1, &key("cargo"), ask).unwrap();
    assert!(!a.ask.context.is_empty());
    q.drop_context(a.id);
    assert!(q.question(a.id).unwrap().ask.context.is_empty());
    // An unknown number changes nothing.
    q.drop_context(QuestionId(a.id.0.wrapping_add(1)));
}

/// The first ask of a request can come with no context while a second
/// caller reads `/proc`: the open question takes the context of the
/// later ask, and a later ask never replaces a context.
#[test]
fn an_open_question_with_no_context_takes_the_context_of_a_later_ask() {
    let mut q = Queue::default();
    let (a, asked) = q.ask(S1, &key("cargo"), read("/home/u/a")).unwrap();
    assert_eq!(asked, Asked::New);
    assert!(a.ask.context.is_empty());
    let with = |cwd: &str| {
        let mut ask = read("/home/u/a");
        ask.context = pent_rules::Context::new(Vec::new(), Some(cwd.into()), Vec::new());
        ask
    };
    let (b, asked) = q.ask(S1, &key("cargo"), with("/w")).unwrap();
    assert_eq!(asked, Asked::Context);
    assert_eq!(b.id, a.id);
    assert_eq!(b.ask.context, with("/w").context);
    assert_eq!(q.question(a.id).unwrap().ask.context, with("/w").context);
    // A second context does not replace the first one, and an ask with
    // no context changes nothing.
    let (c, asked) = q.ask(S1, &key("cargo"), with("/other")).unwrap();
    assert_eq!(asked, Asked::Open);
    assert_eq!(c.ask.context, with("/w").context);
    let (_, asked) = q.ask(S1, &key("cargo"), read("/home/u/a")).unwrap();
    assert_eq!(asked, Asked::Open);
    assert_eq!(q.len(), 1);
}

#[test]
fn pentd_gives_the_number_the_session_and_the_key() {
    let mut q = Queue::default();
    let (a, new_a) = q.ask(S1, &key("cargo"), read("/home/u/a")).unwrap();
    let (b, new_b) = q.ask(S1, &key("cargo"), read("/home/u/b")).unwrap();
    assert!(new_a == Asked::New && new_b == Asked::New);
    // Two codes, and the queue keeps the order of the asks.
    assert_ne!(a.id, b.id);
    assert_eq!(q.open().map(|x| x.id).collect::<Vec<_>>(), [a.id, b.id]);
    assert_eq!(a.ask.session, S1);
    assert_eq!(a.ask.key, key("cargo"));
    // The same access of the same session is the same question.
    let (again, new) = q.ask(S1, &key("cargo"), read("/home/u/a")).unwrap();
    assert_eq!(new, Asked::Open);
    assert_eq!(again.id, a.id);
    // Another session gets its own question.
    let (other, new) = q.ask(S2, &key("cargo"), read("/home/u/a")).unwrap();
    assert_eq!(new, Asked::New);
    assert_ne!(other.id, a.id);
    assert_eq!(q.len(), 3);
}

#[test]
fn one_session_has_at_most_the_limit_of_open_questions() {
    let mut q = Queue::default();
    for i in 0..MAX_OPEN_PER_SESSION {
        assert!(q
            .ask(S1, &key("sh"), read(&format!("/home/u/f{i}")))
            .is_ok());
    }
    assert_eq!(
        q.ask(S1, &key("sh"), read("/home/u/one-more"))
            .map(|(q, _)| q.id),
        Err(RejectReason::TooMany)
    );
    // The same access again is no new question, and another session
    // has its own limit.
    assert!(q.ask(S1, &key("sh"), read("/home/u/f0")).is_ok());
    assert!(q.ask(S2, &key("sh"), read("/home/u/f0")).is_ok());
    // An answer makes room.
    let first = q.open().next().map(|x| x.id).unwrap();
    q.answer(&answer(first, Decision::Allow, 0, Scope::Run))
        .unwrap();
    assert!(q.ask(S1, &key("sh"), read("/home/u/one-more")).is_ok());
}

#[test]
fn a_question_of_an_ended_session_stays_for_a_late_answer_then_goes() {
    let mut q = Queue::default();
    let (a, _) = q.ask(S1, &key("cargo"), read("/home/u/a")).unwrap();
    let (b, _) = q.ask(S1, &key("cargo"), read("/home/u/b")).unwrap();
    let (live, _) = q.ask(S2, &key("cargo"), read("/home/u/c")).unwrap();
    let t0 = Instant::now();
    q.end_session(S1, t0);
    assert_eq!(q.expire(t0 + ORPHAN_TTL - Duration::from_secs(1)).len(), 0);
    // A late answer becomes a rule.
    let res = q
        .answer(&answer(a.id, Decision::Allow, 0, Scope::Remember))
        .unwrap();
    assert!(res.rule.is_some());
    assert_eq!(q.expire(t0 + ORPHAN_TTL).len(), 1, "the other orphan goes");
    assert_eq!(q.open().map(|x| x.id).collect::<Vec<_>>(), vec![live.id]);
    assert!(!q.open().any(|x| x.id == b.id));
}
