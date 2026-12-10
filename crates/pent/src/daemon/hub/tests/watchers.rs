//! The tests of the watchers and the events: the batches, the losses, the
//! first batch of a new watcher, and the end of a session.

use super::super::watchers::EVENT_RESERVE;
use super::*;

#[tokio::test]
async fn a_watcher_gets_the_sessions_and_the_events_in_batches_and_each_loss() {
    let hub = Hub::new(None, None, None);
    let (watcher, mut watched, _close) = Outbox::new();
    hub.handle(&mut Role::Client, &watcher, Message::Watch)
        .await;
    assert!(drain(&mut watched).is_empty(), "nothing to dump yet");

    let (session, _rx, _c) = Outbox::new();
    let mut role = Role::Client;
    let hold = Hold::Run {
        workspace: None,
        key: "cargo".parse().unwrap(),
        command: vec!["cargo".into()],
        home: None,
    };
    hub.handle(&mut role, &session, Message::Hold(hold)).await;
    let Role::Session { id, .. } = role else {
        panic!("no session");
    };
    let batches = drain(&mut watched);
    assert!(
        matches!(&batches[..], [b] if matches!(&b[..], [Message::Session(i)] if i.id == id && i.live))
    );

    // Three events wait for the flush, then come in one batch with the
    // code of the session.
    for t in 0..3 {
        hub.handle(&mut role, &session, event(t)).await;
    }
    assert!(drain(&mut watched).is_empty());
    hub.flush_events();
    let batches = drain(&mut watched);
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].len(), 3);
    assert!(batches[0]
        .iter()
        .all(|m| matches!(m, Message::Event(e) if e.session == id)));

    // The outbox has no room above the reserve: the events are dropped
    // for this watcher, and the connection stays.
    for _ in 0..(OUTBOX_LEN - EVENT_RESERVE) {
        assert!(watcher.send(Batch::of(&Message::End)));
    }
    for t in 3..5 {
        hub.handle(&mut role, &session, event(t)).await;
    }
    hub.flush_events();
    assert_eq!(drain(&mut watched).len(), OUTBOX_LEN - EVENT_RESERVE);
    assert!(hub.lock().watches(&watcher), "the watcher must stay");
    // The next batch that fits names the loss first.
    hub.handle(&mut role, &session, event(5)).await;
    hub.flush_events();
    let batches = drain(&mut watched);
    assert!(matches!(
        &batches[..],
        [b] if matches!(&b[..], [Message::EventsDropped(d), Message::Event(e)] if d.count == 2 && e.time.0 == 5)
    ));

    // The end of the session reaches the watcher after its events.
    hub.handle(&mut role, &session, event(6)).await;
    hub.end(role, &session);
    let batches = drain(&mut watched);
    let all: Vec<&Message> = batches.iter().flatten().collect();
    assert!(
        matches!(&all[..], [Message::Event(e), Message::Session(i)] if e.time.0 == 6 && !i.live)
    );
}

/// The end of a session keeps its workspace in the message to the
/// watchers: pentd still knows the workspace, so the monitor does not
/// say that pentd keeps no rule.
#[tokio::test]
async fn the_end_of_a_session_keeps_its_workspace() {
    let hub = Hub::new(None, None, None);
    let (watcher, mut watched, _close) = Outbox::new();
    hub.handle(&mut Role::Client, &watcher, Message::Watch)
        .await;
    let (session, _rx, _c) = Outbox::new();
    let mut role = Role::Client;
    let app = pent_rules::RulePath::new("/srv/app").unwrap();
    let hold = Hold::Run {
        workspace: Some(app.clone()),
        key: "cargo".parse().unwrap(),
        command: vec!["cargo".into()],
        home: None,
    };
    hub.handle(&mut role, &session, Message::Hold(hold)).await;
    hub.end(role, &session);
    let all: Vec<Message> = drain(&mut watched).into_iter().flatten().collect();
    assert!(
        matches!(&all[..], [Message::Session(a), Message::Session(b)]
                if a.live && !b.live && b.workspace.as_ref() == Some(&app)),
        "{all:?}"
    );
}

/// The first caller of a request that waits can send its ask with no
/// context while a second caller reads `/proc`. The open question takes
/// the context of the later ask, and each watcher gets the question
/// again with the same number.
#[tokio::test]
async fn an_open_question_takes_a_later_context_and_the_watchers_get_it() {
    let hub = hub_with(None);
    let (watcher, mut watched, _c) = Outbox::new();
    hub.handle(&mut Role::Client, &watcher, Message::Watch)
        .await;
    let (mut role, session, mut rx, id) = ask_port_rx(&hub, 5432).await;
    let first = messages(&mut watched);
    assert!(
        matches!(&first[..], [Message::Session(_), Message::Question(q)] if q.id == id && q.ask.context.is_empty()),
        "{first:?}"
    );
    let ask = |cwd: &str| pent_rules::Ask {
        session: SessionId(0),
        key: "cargo".parse().unwrap(),
        program: "psql".into(),
        context: pent_rules::Context::new(Vec::new(), Some(cwd.into()), Vec::new()),
        request: Request::Localhost(NonZeroU16::new(5432).unwrap()),
        class: Class::Normal,
        menu: vec![],
        asked: Timestamp(0),
        deadline: pent_rules::Deadline::new(pent_rules::FILE_DEADLINE).unwrap(),
    };
    hub.handle(&mut role, &session, Message::Ask(ask("/w")))
        .await;
    let again = messages(&mut watched);
    assert!(
        matches!(&again[..], [Message::Question(q)] if q.id == id && q.ask.context == ask("/w").context),
        "{again:?}"
    );
    assert!(matches!(
        &messages(&mut rx)[..],
        [Message::Question(q)] if q.id == id
    ));
    // A third ask with another context changes nothing: the watchers
    // get nothing new.
    hub.handle(&mut role, &session, Message::Ask(ask("/other")))
        .await;
    assert!(messages(&mut watched).is_empty());
    let open = hub.lock().queue.question(id).cloned().unwrap();
    assert_eq!(open.ask.context, ask("/w").context);
}

#[tokio::test]
async fn each_watcher_learns_that_an_old_orphan_is_gone() {
    let hub = hub_with(None);
    let (watcher, mut watched, _c) = Outbox::new();
    hub.handle(&mut Role::Client, &watcher, Message::Watch)
        .await;
    let (role, session, id) = ask_port(&hub, 5432).await;
    let ended = std::time::Instant::now();
    hub.end(role, &session);
    drain(&mut watched);
    hub.expire_at(ended + crate::daemon::queue::ORPHAN_TTL + std::time::Duration::from_secs(1));
    let all: Vec<Message> = drain(&mut watched).into_iter().flatten().collect();
    assert_eq!(all, [Message::Gone(id)]);
    assert_eq!(hub.open_questions(), 0);
}

#[tokio::test]
async fn a_new_watcher_gets_the_sessions_the_questions_and_the_recent_events() {
    let hub = Hub::new(None, None, None);
    let (session, _rx, _c) = Outbox::new();
    let mut role = Role::Client;
    let hold = Hold::Run {
        workspace: None,
        key: "cargo".parse().unwrap(),
        command: vec![],
        home: None,
    };
    hub.handle(&mut role, &session, Message::Hold(hold)).await;
    let (first, mut first_rx, _c1) = Outbox::new();
    hub.handle(&mut Role::Client, &first, Message::Watch).await;
    drain(&mut first_rx);
    hub.handle(&mut role, &session, event(1)).await;
    // A second watcher before the flush: the first one gets the event
    // in a flush, the second one in its dump, and neither gets it two
    // times.
    let (second, mut second_rx, _c2) = Outbox::new();
    hub.handle(&mut Role::Client, &second, Message::Watch).await;
    hub.flush_events();
    let count = |rx: &mut mpsc::Receiver<Batch>| {
        drain(rx)
            .iter()
            .flatten()
            .filter(|m| matches!(m, Message::Event(_)))
            .count()
    };
    assert_eq!(count(&mut first_rx), 1);
    let dump = drain(&mut second_rx);
    assert!(matches!(dump[0][0], Message::Session(_)), "{dump:?}");
    assert_eq!(
        dump.iter()
            .flatten()
            .filter(|m| matches!(m, Message::Event(_)))
            .count(),
        1
    );
}
