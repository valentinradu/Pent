//! The tests of an answer around the write of its rule: a failed write,
//! and a question that comes or goes during the write.

use super::*;

#[test]
fn a_failed_write_resolves_only_the_session_of_the_question() {
    let mut q = Queue::default();
    let (a1, _) = q.ask(S1, &key("cargo"), read("/home/u/reg/a")).unwrap();
    let (a2, _) = q.ask(S2, &key("cargo"), read("/home/u/reg/b")).unwrap();
    let plan = q
        .check(&answer(a1.id, Decision::Allow, 1, Scope::Remember))
        .unwrap();
    // pentd could not write the rule: it resolves with `run`.
    let verdicts = q.resolve(&plan, Scope::Run);
    assert_eq!(verdicts.len(), 1);
    assert_eq!(verdicts[0].0, S1);
    assert_eq!(verdicts[0].1.scope, Scope::Run);
    assert_eq!(q.open().map(|x| x.id).collect::<Vec<_>>(), vec![a2.id]);
}

#[test]
fn a_question_that_comes_during_the_write_is_resolved_too() {
    let mut q = Queue::default();
    let (a, _) = q.ask(S1, &key("cargo"), read("/home/u/reg/a")).unwrap();
    let plan = q
        .check(&answer(a.id, Decision::Allow, 1, Scope::Remember))
        .unwrap();
    // The write takes time; the session asks inside the width.
    let (late, _) = q.ask(S1, &key("cargo"), read("/home/u/reg/late")).unwrap();
    let ids: Vec<QuestionId> = q
        .resolve(&plan, Scope::Remember)
        .iter()
        .map(|(_, v)| v.id)
        .collect();
    assert_eq!(ids, vec![a.id, late.id]);
}

#[test]
fn a_question_that_goes_during_the_write_gets_no_verdict() {
    let mut q = Queue::default();
    let (a, _) = q.ask(S1, &key("cargo"), read("/home/u/reg/a")).unwrap();
    let (b, _) = q.ask(S2, &key("cargo"), read("/home/u/reg/b")).unwrap();
    let plan = q
        .check(&answer(a.id, Decision::Allow, 1, Scope::Remember))
        .unwrap();
    // The write takes time. The session of `a` ended long ago, and the
    // queue drops its orphan meanwhile.
    let t0 = Instant::now();
    q.end_session(S1, t0);
    assert_eq!(q.expire(t0 + ORPHAN_TTL).len(), 1);
    // The kept rule still resolves the other question inside the width,
    // but the answered question gets no verdict.
    let ids: Vec<QuestionId> = q
        .resolve(&plan, Scope::Remember)
        .iter()
        .map(|(_, v)| v.id)
        .collect();
    assert_eq!(ids, vec![b.id]);
}
