//! The tests of the agent of a session: its deny, its justification, and the limits
//! of both.

use super::*;

/// The agent of a session denies its own question for this run and for
/// the exact target; it cannot touch the question of another session,
/// and a client of `pentd.sock` cannot send its messages.
#[tokio::test]
async fn the_agent_of_a_session_denies_only_its_own_questions() {
    let hub = hub_with(None);
    let (watcher, mut watched, _c) = Outbox::new();
    hub.handle(&mut Role::Client, &watcher, Message::Watch)
        .await;
    let (mut role_a, session_a, mut rx_a, id_a) = ask_port_rx(&hub, 5432).await;
    let (mut role_b, session_b, mut rx_b, id_b) = ask_port_rx(&hub, 6379).await;
    drain(&mut watched);

    // The other session gets the refusal of an unknown code, and the
    // question stays open.
    hub.handle(&mut role_b, &session_b, Message::AgentDeny(id_a))
        .await;
    assert!(matches!(
        &messages(&mut rx_b)[..],
        [Message::Rejected(Rejected { id: Some(r), reason: RejectReason::UnknownQuestion })] if *r == id_a
    ));
    let justification = Justify {
        id: id_a,
        reason: reason("x"),
    };
    hub.handle(
        &mut role_b,
        &session_b,
        Message::Justify(justification.clone()),
    )
    .await;
    assert!(matches!(
        &messages(&mut rx_b)[..],
        [Message::Rejected(Rejected {
            reason: RejectReason::UnknownQuestion,
            ..
        })]
    ));
    // A client of the socket may not send them.
    let (client, mut rx_c, _cc) = Outbox::new();
    let mut plain = Role::Client;
    hub.handle(&mut plain, &client, Message::AgentDeny(id_a))
        .await;
    hub.handle(&mut plain, &client, Message::Justify(justification))
        .await;
    let refused = messages(&mut rx_c);
    assert_eq!(refused.len(), 2);
    assert!(refused.iter().all(|m| matches!(
        m,
        Message::Rejected(Rejected {
            reason: RejectReason::NotPermitted,
            ..
        })
    )));
    assert_eq!(hub.lock().queue.len(), 2);
    assert!(drain(&mut watched).is_empty());

    // The own deny: one verdict for the session and one for the watcher,
    // with the scope `run`, the exact target and the source `agent`.
    hub.handle(&mut role_a, &session_a, Message::AgentDeny(id_a))
        .await;
    let port = NonZeroU16::new(5432).unwrap();
    let is_deny = |m: &Message| {
        matches!(m, Message::Verdict(v) if v.id == id_a
                && v.decision == Decision::Deny
                && v.scope == Scope::Run
                && v.source == Source::Agent
                && v.target == Target::Localhost(port))
    };
    let to_a = messages(&mut rx_a);
    assert!(matches!(&to_a[..], [m] if is_deny(m)), "{to_a:?}");
    let to_watcher = messages(&mut watched);
    assert!(
        matches!(&to_watcher[..], [m] if is_deny(m)),
        "{to_watcher:?}"
    );
    assert!(messages(&mut rx_b).is_empty());
    assert_eq!(hub.lock().queue.len(), 1);
    // The question of the other session is still open.
    assert!(hub.lock().queue.open().any(|q| q.id == id_b));
}

/// The deny of the agent names the exact target, also when the menu of
/// the question has wider places.
#[tokio::test]
async fn the_deny_of_the_agent_names_the_exact_target() {
    let hub = hub_with(None);
    let (session, mut rx, _c) = Outbox::new();
    let mut role = Role::Client;
    let hold = Hold::Run {
        workspace: None,
        key: "cargo".parse().unwrap(),
        command: vec![],
        home: None,
    };
    hub.handle(&mut role, &session, Message::Hold(hold)).await;
    let path = pent_rules::RulePath::new("/home/u/proj/src/x.rs").unwrap();
    let request = Request::File {
        kind: pent_rules::FileKind::Read,
        path: path.clone(),
    };
    let ask = pent_rules::Ask {
        session: SessionId(0),
        key: "cargo".parse().unwrap(),
        program: "cat".into(),
        context: pent_rules::Context::default(),
        request,
        class: Class::Normal,
        menu: vec![],
        asked: Timestamp(0),
        deadline: None,
    };
    hub.handle(&mut role, &session, Message::Ask(ask)).await;
    let question = messages(&mut rx)
        .into_iter()
        .find_map(|m| match m {
            Message::Question(q) => Some(q),
            _ => None,
        })
        .unwrap();
    assert!(question.ask.menu.len() > 1, "{:?}", question.ask.menu);
    hub.handle(&mut role, &session, Message::AgentDeny(question.id))
        .await;
    let exact = Target::File {
        kind: pent_rules::FileKind::Read,
        width: pent_rules::PathWidth::Exact(path),
    };
    let replies = messages(&mut rx);
    assert!(
        matches!(&replies[..], [Message::Verdict(v)] if v.target == exact),
        "{replies:?}"
    );
}

/// A justification keeps its reason on the question: the session and each
/// watcher get it, and so do `pent questions` and a new watcher.
#[tokio::test]
async fn a_justification_of_the_agent_reaches_each_watcher() {
    let hub = hub_with(None);
    let (watcher, mut watched, _c) = Outbox::new();
    hub.handle(&mut Role::Client, &watcher, Message::Watch)
        .await;
    let (mut role, session, mut rx, id) = ask_port_rx(&hub, 5432).await;
    drain(&mut watched);
    let justification = Justify {
        id,
        reason: reason("the tests need the database"),
    };
    hub.handle(&mut role, &session, Message::Justify(justification.clone()))
        .await;
    assert_eq!(messages(&mut rx), [Message::Justify(justification.clone())]);
    assert_eq!(
        messages(&mut watched),
        [Message::Justify(justification.clone())]
    );
    // The question stays open for the human.
    assert_eq!(hub.lock().queue.len(), 1);

    let (client, mut rx_c, _cc) = Outbox::new();
    hub.handle(&mut Role::Client, &client, Message::Questions)
        .await;
    let listed = messages(&mut rx_c);
    assert!(
        matches!(&listed[..], [Message::Question(q), Message::Justify(s), Message::End] if q.id == id && *s == justification),
        "{listed:?}"
    );
    let (late, mut rx_late, _cl) = Outbox::new();
    hub.handle(&mut Role::Client, &late, Message::Watch).await;
    assert!(messages(&mut rx_late).contains(&Message::Justify(justification)));
}
