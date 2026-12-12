//! The tests of the events tab and of the rules tab.

use super::*;

fn event(session: u64, time: i64, decided_by: DecidedBy) -> Message {
    Message::Event(Event {
        session: SessionId(session),
        time: Timestamp(time),
        program: "node".into(),
        request: Request::Localhost(NonZeroU16::MIN),
        decided_by,
        cause: None,
    })
}

fn info(id: u64, key: &str) -> Message {
    Message::Session(SessionInfo {
        workspace: None,
        id: SessionId(id),
        key: key.parse().unwrap(),
        command: vec![key.to_string()],
        live: true,
        layers: Vec::new(),
    })
}

#[test]
fn the_events_have_a_limit_filters_and_a_drop_count() {
    let mut m = Model::default();
    m.apply(info(1, "cargo"));
    m.apply(info(2, "node"));
    m.apply(event(1, 1, DecidedBy::Rule(Decision::Allow)));
    m.apply(event(2, 2, DecidedBy::Rule(Decision::Deny)));
    m.apply(event(1, 3, DecidedBy::Hidden));
    m.apply(Message::EventsDropped(EventsDropped { count: 4 }));
    m.apply(Message::EventsDropped(EventsDropped { count: 1 }));
    assert_eq!(m.dropped(), 5);
    m.key(Key::Tab);
    assert_eq!(m.tab(), Tab::Events);
    let times = |m: &Model| m.events().iter().map(|e| e.time.0).collect::<Vec<_>>();
    assert_eq!(times(&m), [1, 2, 3]);
    m.key(Key::Char('f'));
    assert_eq!(m.session_filter(), Some(SessionId(1)));
    assert_eq!(times(&m), [1, 3]);
    m.key(Key::Char('r'));
    assert_eq!(times(&m), [3]);
    m.key(Key::Char('f'));
    assert_eq!(times(&m), [2], "the refusal of session 2");
    m.key(Key::Char('f'));
    assert_eq!(m.session_filter(), None);
    assert_eq!(times(&m), [2, 3]);

    let mut m = Model::default();
    for t in 0..i64::try_from(MAX_EVENTS).unwrap() + 3 {
        m.apply(event(1, t, DecidedBy::Hidden));
    }
    assert_eq!(m.events().len(), MAX_EVENTS);
    assert_eq!(m.events().first().map(|e| e.time.0), Some(3));
}

#[test]
fn the_rules_tab_loads_the_rules_when_it_opens_and_after_a_kept_answer() {
    let mut m = Model::default();
    assert!(m.key(Key::Tab).is_empty());
    assert_eq!(m.tab(), Tab::Events);
    assert_eq!(m.key(Key::Tab), [Action::LoadRules]);
    assert_eq!(m.tab(), Tab::Rules);
    assert_eq!(m.apply(verdict(1, Scope::Remember)), [Action::LoadRules]);
    assert!(m.apply(verdict(2, Scope::Run)).is_empty());
    // `remember here` keeps a rule too.
    assert_eq!(
        m.apply(verdict(3, Scope::RememberHere)),
        [Action::LoadRules]
    );
    m.set_rules(
        vec![
            KeyRules {
                key: "a".parse().unwrap(),
                rules: Ok(vec![]),
            },
            KeyRules {
                key: "b".parse().unwrap(),
                rules: Err("bad".into()),
            },
        ],
        vec![PolicyFile {
            name: "global policy".into(),
            lines: Ok(vec![]),
        }],
    );
    m.key(Key::Down);
    m.key(Key::Down);
    m.key(Key::Down);
    // The selection goes on into the policy files.
    assert_eq!(m.rules().1, 2);
    // Fewer keys after a load keep the selection in the list.
    m.set_rules(vec![], vec![]);
    assert_eq!(m.rules().1, 0);
    assert_eq!(m.key(Key::BackTab), []);
    assert_eq!(m.tab(), Tab::Events);
    assert_eq!(m.key(Key::Char('q')), [Action::Quit]);
}
