//! The tests of the check of an answer, and of the questions that one
//! answer resolves: the width, the scope, the kind and the sensitive class.

use super::*;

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
