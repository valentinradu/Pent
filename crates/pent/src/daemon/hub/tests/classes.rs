//! The tests of the classes of a session: pentd reads them again at each
//! run, and a run with another home gets the classes of that home too.

use super::*;

/// pentd reads its classes again at the start of each run: a port that
/// the settings put into the pent class after the start of pentd gets
/// no question in a later run. A source that gives `None` (settings
/// that pentd cannot read) keeps the classes.
#[tokio::test]
async fn each_run_reads_the_classes_again() {
    let hub = hub_with(None);
    let port = NonZeroU16::new(8012).unwrap();
    // Before the change, the port is a normal question.
    let _first = ask_port(&hub, 8012).await;
    let advised = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = Arc::clone(&advised);
    hub.set_class_source(Box::new(move || {
        flag.load(std::sync::atomic::Ordering::SeqCst)
            .then(|| Classes::new(std::path::Path::new("/home/u"), &[]).with_pent_ports(&[port]))
    }));
    // A source with no answer keeps the classes: still a question.
    let _kept = ask_port(&hub, 8012).await;
    advised.store(true, std::sync::atomic::Ordering::SeqCst);
    let (session, mut rx, _c) = Outbox::new();
    let mut role = Role::Client;
    let hold = Hold::Run {
        workspace: None,
        key: "cargo".parse().unwrap(),
        command: vec![],
        home: None,
    };
    hub.handle(&mut role, &session, Message::Hold(hold)).await;
    let request = pent_rules::Ask {
        session: SessionId(0),
        key: "cargo".parse().unwrap(),
        program: "psql".into(),
        context: pent_rules::Context::default(),
        request: Request::Localhost(port),
        class: Class::Normal,
        menu: vec![],
        asked: Timestamp(0),
        deadline: pent_rules::Deadline::new(pent_rules::FILE_DEADLINE).unwrap(),
    };
    hub.handle(&mut role, &session, Message::Ask(request)).await;
    assert!(matches!(
        &messages(&mut rx)[..],
        [Message::Rejected(Rejected {
            reason: RejectReason::NoAnswer,
            ..
        })]
    ));
}

/// The classes of a session with another home are built one time, at
/// the hold; a session with no home uses the classes of pentd.
#[tokio::test]
async fn a_session_gets_its_classes_at_the_hold() {
    let hub = hub_with(None);
    for (home, own) in [(None, false), (Some("/srv/alt"), true)] {
        let (session, _rx, _c) = Outbox::new();
        let mut role = Role::Client;
        let hold = Hold::Run {
            workspace: None,
            key: "cargo".parse().unwrap(),
            command: vec![],
            home: home.map(|h| pent_rules::RulePath::new(h).unwrap()),
        };
        hub.handle(&mut role, &session, Message::Hold(hold)).await;
        assert!(
            matches!(&role, Role::Session { classes, .. } if classes.is_some() == own),
            "{home:?}: {role:?}"
        );
    }
}

/// A session with another home directory (`pent run --env HOME=...`)
/// gets the classes of that home for its questions, and the home of
/// pentd keeps its own: a credential in either home is sensitive.
#[tokio::test]
async fn a_session_classifies_with_its_own_home_too() {
    let hub = hub_with(None);
    let class_of = |home: Option<&str>, path: &str| {
        let hub = Arc::clone(&hub);
        let (home, path) = (home.map(str::to_string), path.to_string());
        async move {
            let (session, mut rx, _c) = Outbox::new();
            let mut role = Role::Client;
            let hold = Hold::Run {
                workspace: None,
                key: "cargo".parse().unwrap(),
                command: vec![],
                home: home.map(|h| pent_rules::RulePath::new(h).unwrap()),
            };
            hub.handle(&mut role, &session, Message::Hold(hold)).await;
            let ask = pent_rules::Ask {
                session: SessionId(0),
                key: "cargo".parse().unwrap(),
                program: "cat".into(),
                context: pent_rules::Context::default(),
                request: Request::File {
                    kind: pent_rules::FileKind::Read,
                    path: pent_rules::RulePath::new(path).unwrap(),
                },
                class: Class::Normal,
                menu: vec![],
                asked: Timestamp(0),
                deadline: pent_rules::Deadline::new(pent_rules::FILE_DEADLINE).unwrap(),
            };
            hub.handle(&mut role, &session, Message::Ask(ask)).await;
            messages(&mut rx)
                .into_iter()
                .find_map(|m| match m {
                    Message::Question(q) => Some(q.ask.class),
                    _ => None,
                })
                .unwrap()
        }
    };
    let sensitive = |c: &Class| matches!(c, Class::Sensitive(_));
    assert!(!sensitive(
        &class_of(None, "/srv/alt/.ssh/id_ed25519").await
    ));
    assert!(sensitive(
        &class_of(Some("/srv/alt"), "/srv/alt/.ssh/id_ed25519").await
    ));
    assert!(sensitive(
        &class_of(Some("/srv/alt"), "/home/u/.ssh/id_ed25519").await
    ));
}
