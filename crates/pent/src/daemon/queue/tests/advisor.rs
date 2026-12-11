//! The tests of the consults of the advisor: the newest advice, and the
//! limit of the consults of one question.

use super::*;

/// An advice replaces only the advice of an older consult: a slow old
/// consult cannot replace the advice that read the reason of the
/// agent, but an old advice shows while the newer consult runs, and
/// stays when the newer one fails.
#[test]
fn only_the_newest_consult_keeps_its_advice() {
    let mut q = Queue::default();
    let (a, _) = q.ask(S1, &key("cargo"), read("/home/u/a")).unwrap();
    let advice = |why: &str| Advice {
        id: a.id,
        note: pent_rules::AdvisorNote::try_from(why.to_string()).unwrap(),
        recommendation: None,
    };
    let first = q.begin_consult(a.id).unwrap();
    let second = q.begin_consult(a.id).unwrap();
    assert!(!q.is_consult(a.id, first) && q.is_consult(a.id, second));
    assert!(q.set_advice(&advice("new"), second));
    assert!(!q.set_advice(&advice("old"), first));
    let kept: Vec<&str> = q.advices().map(|a| a.note.as_str()).collect();
    assert_eq!(kept, ["new"]);
    // The old consult ends first: its advice shows, and the newer one
    // replaces it. When the newer one fails, the old advice stays.
    let (b, _) = q.ask(S1, &key("cargo"), read("/home/u/b")).unwrap();
    let first = q.begin_consult(b.id).unwrap();
    let second = q.begin_consult(b.id).unwrap();
    let of_b = |why: &str| Advice {
        id: b.id,
        ..advice(why)
    };
    assert!(q.set_advice(&of_b("old"), first));
    assert!(q.set_advice(&of_b("new"), second));
    assert!(!q.set_advice(&of_b("older"), first));
    let kept: Vec<&str> = q
        .advices()
        .filter(|x| x.id == b.id)
        .map(|x| x.note.as_str())
        .collect();
    assert_eq!(kept, ["new"]);
    assert!(q
        .begin_consult(QuestionId(a.id.0.wrapping_add(1)))
        .is_none());
}

/// A question has at most `MAX_CONSULTS` consults, and a skip with the
/// same reason again is no new reason.
#[test]
fn the_consults_of_one_question_have_a_limit() {
    let mut q = Queue::default();
    let (a, _) = q.ask(S1, &key("cargo"), read("/home/u/a")).unwrap();
    for _ in 0..MAX_CONSULTS {
        assert!(q.begin_consult(a.id).is_some());
    }
    assert!(q.begin_consult(a.id).is_none());
    let skip = |why: &str| Skip {
        id: a.id,
        reason: AgentReason::try_from(why.to_string()).unwrap(),
    };
    assert_eq!(q.skip(S1, &skip("one")), Ok(true));
    assert_eq!(q.skip(S1, &skip("one")), Ok(false));
    assert_eq!(q.skip(S1, &skip("two")), Ok(true));
}
