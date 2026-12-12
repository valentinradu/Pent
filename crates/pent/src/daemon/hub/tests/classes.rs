//! The tests of the classes of a session: a run with another home gets the
//! classes of that home too.

use super::*;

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
                deadline: None,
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
