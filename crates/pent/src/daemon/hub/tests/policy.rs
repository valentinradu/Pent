//! The questions about project policies: pentd numbers them, sends them to
//! the session and to each watcher, and relays the answer of a client.

use pent_rules::{PolicyAnswer, PolicyAsk, PolicyChoice, RejectReason};

use super::*;

fn ask() -> PolicyAsk {
    PolicyAsk {
        folder: pent_rules::RulePath::new(std::path::PathBuf::from("/home/u/app")).unwrap(),
        text: "version = 2\n".into(),
        verified: None,
        problem: "the signature is missing".into(),
    }
}

/// Hold a session of `cargo`, and ask about a policy.
async fn hold_and_ask(hub: &Arc<Hub>) -> (Role, Outbox, mpsc::Receiver<Batch>, QuestionId) {
    let (session, mut rx, _c) = Outbox::new();
    let mut role = Role::Client;
    let hold = Hold::Run {
        workspace: None,
        key: "cargo".parse().unwrap(),
        command: vec![],
        home: None,
    };
    hub.handle(&mut role, &session, Message::Hold(hold)).await;
    hub.handle(&mut role, &session, Message::PolicyAsk(ask()))
        .await;
    let id = messages(&mut rx)
        .into_iter()
        .find_map(|m| match m {
            Message::PolicyQuestion(q) => Some(q.id),
            _ => None,
        })
        .unwrap();
    (role, session, rx, id)
}

/// A watcher and its messages.
async fn watcher(hub: &Arc<Hub>) -> (Role, Outbox, mpsc::Receiver<Batch>) {
    let (outbox, rx, _c) = Outbox::new();
    let mut role = Role::Client;
    hub.handle(&mut role, &outbox, Message::Watch).await;
    (role, outbox, rx)
}

#[tokio::test]
async fn a_policy_question_reaches_each_watcher_and_its_answer_the_session() {
    let hub = hub_with(None);
    let (_w_role, _w, mut w_rx) = watcher(&hub).await;
    let (_role, _session, mut s_rx, id) = hold_and_ask(&hub).await;
    assert_eq!(hub.open_questions(), 1);
    let seen = messages(&mut w_rx);
    assert!(
        seen.iter()
            .any(|m| matches!(m, Message::PolicyQuestion(q) if q.id == id && q.ask == ask())),
        "{seen:?}"
    );
    // A new watcher gets the open policy question too.
    let (_l_role, _late, mut late_rx) = watcher(&hub).await;
    assert!(messages(&mut late_rx)
        .iter()
        .any(|m| matches!(m, Message::PolicyQuestion(q) if q.id == id)));
    // A client answers.
    let (client, _rx, _c) = Outbox::new();
    let mut role = Role::Client;
    let answer = PolicyAnswer {
        id,
        choice: PolicyChoice::Signed,
    };
    hub.handle(&mut role, &client, Message::PolicyAnswer(answer))
        .await;
    assert_eq!(messages(&mut s_rx), vec![Message::PolicyAnswer(answer)]);
    assert!(messages(&mut w_rx).contains(&Message::PolicyAnswer(answer)));
    assert_eq!(hub.open_questions(), 0);
    // A second answer finds no question.
    hub.handle(&mut role, &client, Message::PolicyAnswer(answer))
        .await;
    assert!(messages(&mut s_rx).is_empty());
}

#[tokio::test]
async fn a_session_cannot_answer_a_policy_question() {
    let hub = hub_with(None);
    let (mut role, session, mut rx, id) = hold_and_ask(&hub).await;
    let answer = PolicyAnswer {
        id,
        choice: PolicyChoice::Signed,
    };
    hub.handle(&mut role, &session, Message::PolicyAnswer(answer))
        .await;
    assert_eq!(
        messages(&mut rx),
        vec![Message::Rejected(Rejected {
            id: Some(id),
            reason: RejectReason::NotPermitted
        })]
    );
    assert_eq!(hub.open_questions(), 1);
    // A client with no hold cannot ask.
    let (client, mut c_rx, _c) = Outbox::new();
    let mut client_role = Role::Client;
    hub.handle(&mut client_role, &client, Message::PolicyAsk(ask()))
        .await;
    assert!(matches!(
        messages(&mut c_rx).as_slice(),
        [Message::Rejected(Rejected {
            reason: RejectReason::NotPermitted,
            ..
        })]
    ));
}

#[tokio::test]
async fn the_end_of_a_run_drops_its_policy_question() {
    let hub = hub_with(None);
    let (_w_role, w, mut w_rx) = watcher(&hub).await;
    let (role, session, _rx, id) = hold_and_ask(&hub).await;
    hub.end(role, &session);
    assert_eq!(hub.open_questions(), 0);
    assert!(messages(&mut w_rx).contains(&Message::Gone(id)));
    drop(w);
}

#[tokio::test]
async fn a_policy_question_above_the_limit_gets_the_signed_copy() {
    let hub = hub_with(None);
    let (mut role, session, mut rx, _id) = hold_and_ask(&hub).await;
    for _ in 1..super::super::policy::MAX_FOR_SESSION {
        hub.handle(&mut role, &session, Message::PolicyAsk(ask()))
            .await;
    }
    drop(messages(&mut rx));
    hub.handle(&mut role, &session, Message::PolicyAsk(ask()))
        .await;
    assert!(matches!(
        messages(&mut rx).as_slice(),
        [Message::PolicyAnswer(PolicyAnswer {
            choice: PolicyChoice::Verified,
            ..
        })]
    ));
}

#[tokio::test]
async fn the_layers_of_a_run_reach_each_watcher_in_its_session() {
    use pent_rules::{Area, LayerInfo, LayerName, PolicyVerdict, SignedBy};
    let hub = hub_with(None);
    let (_w_role, _w, mut w_rx) = watcher(&hub).await;
    let (mut role, session, _rx, _id) = hold_and_ask(&hub).await;
    let layers = vec![
        LayerInfo {
            layer: LayerName::Global,
            signed: None,
            defaults: vec![(Area::Files, PolicyVerdict::Ask)],
            only: vec![],
        },
        LayerInfo {
            layer: LayerName::Project(
                pent_rules::RulePath::new(std::path::PathBuf::from("/home/u/app")).unwrap(),
            ),
            signed: Some(SignedBy {
                signer: "me".into(),
                time: 1000,
            }),
            defaults: vec![],
            only: vec![],
        },
    ];
    hub.handle(&mut role, &session, Message::Layers(layers.clone()))
        .await;
    assert!(messages(&mut w_rx)
        .iter()
        .any(|m| matches!(m, Message::Session(info) if info.layers == layers)),);
    // A client with no hold cannot send layers.
    let (client, mut c_rx, _c) = Outbox::new();
    let mut client_role = Role::Client;
    hub.handle(&mut client_role, &client, Message::Layers(layers))
        .await;
    assert!(matches!(
        messages(&mut c_rx).as_slice(),
        [Message::Rejected(_)]
    ));
}
