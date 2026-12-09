
use std::time::Instant;

use pent_rules::{
    Deadline, FileKind, MenuIndex, PathWidth, Request, RulePath, Sensitive, Timestamp,
    FILE_DEADLINE,
};

use super::*;

fn key(k: &str) -> RuleKey {
    k.parse().unwrap()
}

fn path(p: &str) -> RulePath {
    RulePath::new(p).unwrap()
}

/// A read of `p` with the menu: the exact path, then the subtree of
/// each parent below `/home`.
fn read(p: &str) -> Ask {
    let rp = path(p);
    let mut menu = vec![Target::File {
        kind: FileKind::Read,
        width: PathWidth::Exact(rp.clone()),
    }];
    for dir in rp.as_path().ancestors().skip(1) {
        if dir.components().count() <= 2 {
            break;
        }
        menu.push(Target::File {
            kind: FileKind::Read,
            width: PathWidth::Subtree(path(dir.to_str().unwrap())),
        });
    }
    Ask {
        // pentd replaces the session and the key.
        session: SessionId(999),
        key: key("ignored"),
        program: "cat".into(),
        context: pent_rules::Context::default(),
        request: Request::File {
            kind: FileKind::Read,
            path: rp,
        },
        class: Class::Normal,
        menu,
        asked: Timestamp(0),
        deadline: Deadline::new(FILE_DEADLINE).unwrap(),
    }
}

fn answer(id: QuestionId, decision: Decision, width: u16, scope: Scope) -> Answer {
    Answer {
        id,
        decision,
        width: MenuIndex(width),
        scope,
        source: Source::Human,
    }
}

const S1: SessionId = SessionId(1);
const S2: SessionId = SessionId(2);

/// An advice replaces only the advice of an older consult: a slow old
/// consult cannot replace the advice that read the reason of the
/// agent, but an old advice shows while the newer consult runs, and
/// stays when the newer one fails.
/// `remember here` resolves only the questions of the same run, as
/// `this run`: a run in another workspace must not get the answer.
#[test]
fn remember_here_resolves_only_the_same_run() {
    let target = Target::File {
        kind: FileKind::Read,
        width: PathWidth::Subtree(path("/home/u")),
    };
    let key = key("cargo");
    let mut other = read("/home/u/b");
    other.key = key.clone();
    other.session = SessionId(2);
    let mut same = other.clone();
    same.session = S1;
    for (scope, resolves_other) in [
        (Scope::Run, false),
        (Scope::RememberHere, false),
        (Scope::Remember, true),
    ] {
        let answer = Resolving::new(&key, S1, &target, Decision::Allow, scope);
        assert!(answer.resolves(&same), "{scope:?}");
        assert_eq!(answer.resolves(&other), resolves_other, "{scope:?}");
    }
}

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
fn only_the_newest_consult_keeps_its_advice() {
    let mut q = Queue::default();
    let (a, _) = q.ask(S1, &key("cargo"), read("/home/u/a")).unwrap();
    let advice = |why: &str| Advice {
        id: a.id,
        note: pent_rules::AdvisorNote::try_from(why.to_string()).unwrap(),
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
fn an_answer_is_checked() {
    let mut q = Queue::default();
    let (a, _) = q.ask(S1, &key("cargo"), read("/home/u/x/a")).unwrap();
    assert_eq!(
        q.answer(&answer(QuestionId(42), Decision::Allow, 0, Scope::Run)),
        Err(RejectReason::UnknownQuestion)
    );
    assert_eq!(
        q.answer(&answer(a.id, Decision::Allow, 9, Scope::Run)),
        Err(RejectReason::BadWidth)
    );
    let mut model = answer(a.id, Decision::Allow, 0, Scope::Run);
    model.source = Source::Model;
    assert_eq!(q.answer(&model), Err(RejectReason::NotHuman));
    // A refused answer leaves the question open.
    assert_eq!(q.len(), 1);
}

#[test]
fn a_wide_answer_resolves_each_question_inside_its_width() {
    let mut q = Queue::default();
    let (a, _) = q
        .ask(S1, &key("cargo"), read("/home/u/reg/src/a.rs"))
        .unwrap();
    let (b, _) = q
        .ask(S1, &key("cargo"), read("/home/u/reg/src/b.rs"))
        .unwrap();
    let (c, _) = q.ask(S1, &key("cargo"), read("/home/u/other/c")).unwrap();
    // Width 2: the subtree `/home/u/reg`.
    let res = q
        .answer(&answer(a.id, Decision::Allow, 2, Scope::Run))
        .unwrap();
    let ids: Vec<QuestionId> = res.verdicts.iter().map(|(_, v)| v.id).collect();
    assert_eq!(ids, vec![a.id, b.id]);
    assert!(res.rule.is_none(), "the scope run writes no rule");
    assert_eq!(q.open().map(|x| x.id).collect::<Vec<_>>(), vec![c.id]);
    for (_, v) in &res.verdicts {
        assert_eq!(
            v.target,
            Target::File {
                kind: FileKind::Read,
                width: PathWidth::Subtree(path("/home/u/reg")),
            }
        );
    }
}

#[test]
fn the_scope_decides_which_sessions_share_the_answer() {
    let mut q = Queue::default();
    let (a1, _) = q.ask(S1, &key("cargo"), read("/home/u/reg/a")).unwrap();
    let (a2, _) = q.ask(S2, &key("cargo"), read("/home/u/reg/b")).unwrap();
    let (other_key, _) = q.ask(S2, &key("npm"), read("/home/u/reg/c")).unwrap();
    let res = q
        .answer(&answer(a1.id, Decision::Allow, 1, Scope::Run))
        .unwrap();
    assert_eq!(
        res.verdicts.len(),
        1,
        "run: only the session of the question"
    );
    assert_eq!(res.verdicts[0].0, S1);

    let (a1b, _) = q.ask(S1, &key("cargo"), read("/home/u/reg/d")).unwrap();
    let res = q
        .answer(&answer(a1b.id, Decision::Deny, 1, Scope::Remember))
        .unwrap();
    let mut got: Vec<(SessionId, QuestionId)> =
        res.verdicts.iter().map(|(s, v)| (*s, v.id)).collect();
    got.sort();
    assert_eq!(got, vec![(S1, a1b.id), (S2, a2.id)]);
    assert!(res
        .verdicts
        .iter()
        .all(|(_, v)| v.decision == Decision::Deny));
    let rule = res.rule.unwrap();
    assert_eq!(rule.decision, Decision::Deny);
    assert_eq!(rule.source, Source::Human);
    assert_eq!(res.key, key("cargo"));
    // Another key never shares an answer.
    assert_eq!(
        q.open().map(|x| x.id).collect::<Vec<_>>(),
        vec![other_key.id]
    );
}

#[test]
fn a_wide_answer_does_not_resolve_a_sensitive_question() {
    let mut q = Queue::default();
    let (normal, _) = q
        .ask(S1, &key("sh"), read("/home/u/.ssh/known_hosts"))
        .unwrap();
    let mut secret = read("/home/u/.ssh/id_ed25519");
    secret.class = Class::Sensitive(Sensitive::Credential);
    secret.menu.truncate(1);
    let (secret, _) = q.ask(S1, &key("sh"), secret).unwrap();
    // The subtree `/home/u/.ssh` covers both paths.
    let res = q
        .answer(&answer(normal.id, Decision::Allow, 1, Scope::Remember))
        .unwrap();
    assert_eq!(res.verdicts.len(), 1);
    assert_eq!(q.open().map(|x| x.id).collect::<Vec<_>>(), vec![secret.id]);
    // Its own exact answer resolves it.
    let res = q
        .answer(&answer(secret.id, Decision::Deny, 0, Scope::Remember))
        .unwrap();
    assert_eq!(res.verdicts.len(), 1);
    assert_eq!(q.len(), 0);
}

#[test]
fn a_sensitive_question_takes_only_its_exact_target_whatever_its_menu() {
    let mut q = Queue::default();
    // A faulty session sends a wide entry in the menu of a sensitive
    // question.
    let mut secret = read("/home/u/.ssh/id_ed25519");
    secret.class = Class::Sensitive(Sensitive::Credential);
    let (secret, _) = q.ask(S1, &key("sh"), secret).unwrap();
    assert!(secret.ask.menu.len() > 1);
    assert_eq!(
        q.answer(&answer(secret.id, Decision::Allow, 1, Scope::Remember)),
        Err(RejectReason::BadWidth)
    );
    // A faulty menu with a wide entry first is refused too.
    let mut swapped = read("/home/u/.aws/credentials");
    swapped.class = Class::Sensitive(Sensitive::Credential);
    swapped.menu.reverse();
    let (swapped, _) = q.ask(S1, &key("sh"), swapped).unwrap();
    assert_eq!(
        q.answer(&answer(swapped.id, Decision::Allow, 0, Scope::Remember)),
        Err(RejectReason::BadWidth)
    );
    let exact = u16::try_from(swapped.ask.menu.len() - 1).unwrap();
    let res = q
        .answer(&answer(swapped.id, Decision::Allow, exact, Scope::Remember))
        .unwrap();
    assert_eq!(res.verdicts.len(), 1);
    // The first one is still open, and its exact target works.
    let res = q
        .answer(&answer(secret.id, Decision::Deny, 0, Scope::Run))
        .unwrap();
    assert_eq!(res.verdicts.len(), 1);
}

#[test]
fn a_target_must_have_the_kind_of_the_access_and_cover_it() {
    let mut q = Queue::default();
    // A faulty session puts a write rule on `/home` and a rule for
    // another path in the menu of a read question.
    let mut faulty = read("/home/u/a");
    faulty.menu.push(Target::File {
        kind: FileKind::Write,
        width: PathWidth::Subtree(path("/home/u")),
    });
    faulty.menu.push(Target::File {
        kind: FileKind::Read,
        width: PathWidth::Exact(path("/etc/shadow")),
    });
    let (faulty, _) = q.ask(S1, &key("sh"), faulty).unwrap();
    let last = u16::try_from(faulty.ask.menu.len() - 1).unwrap();
    for width in [last - 1, last] {
        assert_eq!(
            q.answer(&answer(faulty.id, Decision::Allow, width, Scope::Remember)),
            Err(RejectReason::BadWidth),
            "width {width}"
        );
    }
    assert!(q
        .answer(&answer(faulty.id, Decision::Allow, 0, Scope::Run))
        .is_ok());
}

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
fn a_deny_does_not_resolve_a_question_with_another_kind() {
    let mut q = Queue::default();
    let (r, _) = q.ask(S1, &key("sh"), read("/home/u/x/a")).unwrap();
    let mut write = read("/home/u/x/b");
    write.request = Request::File {
        kind: FileKind::Write,
        path: path("/home/u/x/b"),
    };
    let (w, _) = q.ask(S1, &key("sh"), write).unwrap();
    // A read rule on the subtree does not cover a write.
    let res = q
        .answer(&answer(r.id, Decision::Allow, 1, Scope::Run))
        .unwrap();
    assert_eq!(res.verdicts.len(), 1);
    assert_eq!(q.open().map(|x| x.id).collect::<Vec<_>>(), vec![w.id]);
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
