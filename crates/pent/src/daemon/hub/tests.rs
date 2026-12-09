
use std::num::NonZeroU16;

use pent_rules::{DecidedBy, Decision, Event, MenuIndex, Request, Source, Target, Timestamp};

use super::*;

/// The messages of each batch that waits in `rx`.
fn drain(rx: &mut mpsc::Receiver<Batch>) -> Vec<Vec<Message>> {
    let mut batches = Vec::new();
    while let Ok(batch) = rx.try_recv() {
        let text = String::from_utf8(batch.as_bytes().to_vec()).unwrap();
        batches.push(
            text.lines()
                .map(|l| Message::decode_line(l).unwrap())
                .collect(),
        );
    }
    batches
}

fn event(time: i64) -> Message {
    Message::Event(Event {
        session: SessionId(0),
        time: Timestamp(time),
        program: "node".into(),
        request: Request::Localhost(NonZeroU16::MIN),
        decided_by: DecidedBy::Rule(Decision::Allow),
    })
}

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

/// The advisor reads the rules of the run: the rules of the key and of
/// its profiles that hold in the workspace of the session, not a rule of
/// another workspace.
#[test]
fn the_advisor_reads_the_rules_of_the_run() {
    use pent_rules::{FileKind, PathWidth, RulePath};
    let root = tempfile::tempdir().unwrap();
    let dirs = pent_settings::PentDirs {
        config: root.path().join("config"),
        state: root.path().join("state"),
    };
    let (keys, profiles) = (RuleStore::new(&dirs), RuleStore::profiles(&dirs));
    let rule = |path: &str, workspace: Option<&str>| Rule {
        target: Target::File {
            kind: FileKind::Read,
            width: PathWidth::Subtree(RulePath::new(path).unwrap()),
        },
        decision: Decision::Allow,
        source: Source::Human,
        created: std::time::SystemTime::UNIX_EPOCH,
        workspace: workspace.map(|w| RulePath::new(w).unwrap()),
    };
    let key: RuleKey = "cargo".parse().unwrap();
    let own = rule("/home/u/src", None);
    let here = rule("/srv/app/target", Some("/srv/app"));
    let there = rule("/srv/other/target", Some("/srv/other"));
    keys.update(&key, |s| {
        s.rules.extend([own.clone(), here.clone(), there.clone()]);
    })
    .unwrap();
    let rust: RuleKey = "rust".parse().unwrap();
    let reg = rule("/home/u/.cargo/registry", None);
    profiles
        .update(&rust, |s| s.rules.push(reg.clone()))
        .unwrap();
    profiles.update_links(|l| l.add(&key, &rust)).unwrap();
    let app = RulePath::new("/srv/app").unwrap();
    assert_eq!(
        advisor_rules(Some(&keys), Some(&profiles), &key, Some(&app)),
        [own.clone(), here.clone(), reg]
    );
    // Without the store of the profiles, the own rules of the
    // workspace.
    assert_eq!(
        advisor_rules(Some(&keys), None, &key, Some(&app)),
        [own.clone(), here]
    );
    assert_eq!(advisor_rules(Some(&keys), None, &key, None), [own]);
    assert!(advisor_rules(None, Some(&profiles), &key, None).is_empty());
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

/// A hub with the classes of the home `/home/u` and the rule store
/// `rules`.
fn hub_with(rules: Option<RuleStore>) -> Arc<Hub> {
    Hub::new(
        rules,
        None,
        Some(Classes::new(std::path::Path::new("/home/u"), &[])),
    )
}

/// Hold a session of `cargo` and ask for the port `port`.
async fn ask_port(hub: &Arc<Hub>, port: u16) -> (Role, Outbox, QuestionId) {
    let (role, session, _rx, id) = ask_port_rx(hub, port).await;
    (role, session, id)
}

/// [`ask_port`], and the messages of pentd to the session.
async fn ask_port_rx(
    hub: &Arc<Hub>,
    port: u16,
) -> (Role, Outbox, mpsc::Receiver<Batch>, QuestionId) {
    let (session, mut rx, _c) = Outbox::new();
    let mut role = Role::Client;
    let hold = Hold::Run {
        workspace: None,
        key: "cargo".parse().unwrap(),
        command: vec![],
        home: None,
    };
    hub.handle(&mut role, &session, Message::Hold(hold)).await;
    let port = NonZeroU16::new(port).unwrap();
    let ask = pent_rules::Ask {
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
    hub.handle(&mut role, &session, Message::Ask(ask)).await;
    let id = drain(&mut rx)
        .into_iter()
        .flatten()
        .find_map(|m| match m {
            Message::Question(q) => Some(q.id),
            _ => None,
        })
        .unwrap();
    (role, session, rx, id)
}

/// The messages of each batch in `rx`, in one list.
fn messages(rx: &mut mpsc::Receiver<Batch>) -> Vec<Message> {
    drain(rx).into_iter().flatten().collect()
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

fn reason(text: &str) -> pent_rules::AgentReason {
    pent_rules::AgentReason::try_from(text.to_string()).unwrap()
}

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
    let skip = Skip {
        id: id_a,
        reason: reason("x"),
    };
    hub.handle(&mut role_b, &session_b, Message::Skip(skip.clone()))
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
    hub.handle(&mut plain, &client, Message::Skip(skip)).await;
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
        deadline: pent_rules::Deadline::new(pent_rules::FILE_DEADLINE).unwrap(),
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

/// An advisor for the tests: it gives `note` and keeps the reason of the
/// agent of each case.
struct FakeAdvisor {
    note: pent_rules::AdvisorNote,
    seen: std::sync::Mutex<Vec<Option<String>>>,
}

impl crate::advisor::Advisor for FakeAdvisor {
    fn annotate(
        &self,
        case: &crate::advisor::advice::Case<'_>,
    ) -> Result<pent_rules::AdvisorNote, crate::advisor::AdvisorError> {
        self.seen
            .lock()
            .unwrap()
            .push(case.reason.map(|r| r.as_str().to_string()));
        Ok(self.note.clone())
    }
}

/// An advisor that takes 50 ms for each advice, and counts the calls that
/// run at one time.
#[derive(Default)]
struct SlowAdvisor {
    now: std::sync::atomic::AtomicUsize,
    most: std::sync::atomic::AtomicUsize,
    done: std::sync::atomic::AtomicUsize,
}

impl crate::advisor::Advisor for SlowAdvisor {
    fn annotate(
        &self,
        _case: &crate::advisor::advice::Case<'_>,
    ) -> Result<pent_rules::AdvisorNote, crate::advisor::AdvisorError> {
        use std::sync::atomic::Ordering::SeqCst;
        let now = self.now.fetch_add(1, SeqCst) + 1;
        self.most.fetch_max(now, SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(50));
        self.now.fetch_sub(1, SeqCst);
        self.done.fetch_add(1, SeqCst);
        Err(crate::advisor::AdvisorError::Infer("slow".into()))
    }
}

fn fake(note: &str) -> Arc<FakeAdvisor> {
    Arc::new(FakeAdvisor {
        note: pent_rules::AdvisorNote::try_from(note.to_string()).unwrap(),
        seen: std::sync::Mutex::new(Vec::new()),
    })
}

/// A hub with the advisor `advisor` and a rule store in `state`.
fn advised_hub(state: &std::path::Path, advisor: Arc<FakeAdvisor>) -> Arc<Hub> {
    let dirs =
        pent_settings::PentDirs::from_vars(None, Some(state.into()), Some(state.into())).unwrap();
    let hub = hub_with(Some(RuleStore::new(&dirs)));
    hub.set_advisor(advisor);
    hub
}

/// The messages that reach `rx` within two seconds, until `done`.
async fn wait_for(
    rx: &mut mpsc::Receiver<Batch>,
    done: impl Fn(&[Message]) -> bool,
) -> Vec<Message> {
    let mut all = Vec::new();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    while !done(&all) && tokio::time::Instant::now() < deadline {
        all.extend(messages(rx));
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    all
}

/// Ask for the file `path` in a new session of `cargo`.
async fn ask_file(hub: &Arc<Hub>, path: &str) -> (Role, Outbox, mpsc::Receiver<Batch>, QuestionId) {
    let (session, mut rx, _c) = Outbox::new();
    let mut role = Role::Client;
    let hold = Hold::Run {
        workspace: None,
        key: "cargo".parse().unwrap(),
        command: vec!["cargo".into(), "build".into()],
        home: None,
    };
    hub.handle(&mut role, &session, Message::Hold(hold)).await;
    let ask = pent_rules::Ask {
        session: SessionId(0),
        key: "cargo".parse().unwrap(),
        program: "cargo".into(),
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
    let id = messages(&mut rx)
        .into_iter()
        .find_map(|m| match m {
            Message::Question(q) => Some(q.id),
            _ => None,
        })
        .unwrap();
    (role, session, rx, id)
}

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

/// The advisor only advises: each watcher gets the advice, the question
/// stays open, and `pent questions` and a new watcher get the advice
/// too. A skip of the agent asks the advisor again, with the reason.
#[tokio::test]
async fn the_advisor_only_advises() {
    let state = tempfile::tempdir().unwrap();
    let advisor = fake("The sources of the workspace; the build reads them.");
    let hub = advised_hub(state.path(), Arc::clone(&advisor));
    let (watcher, mut watched, _c) = Outbox::new();
    hub.handle(&mut Role::Client, &watcher, Message::Watch)
        .await;
    let (mut role, session, _rx, id) = ask_file(&hub, "/home/u/proj/a.rs").await;
    let got = wait_for(&mut watched, |m| {
        m.iter().any(|m| matches!(m, Message::Advice(_)))
    })
    .await;
    let advice = got
        .iter()
        .find_map(|m| match m {
            Message::Advice(a) => Some(a.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        (advice.id, advice.note.as_str()),
        (id, "The sources of the workspace; the build reads them.")
    );
    assert!(
        !got.iter().any(|m| matches!(m, Message::Verdict(_))),
        "{got:?}"
    );
    assert_eq!(hub.lock().queue.len(), 1);
    let (client, mut rx_c, _cc) = Outbox::new();
    hub.handle(&mut Role::Client, &client, Message::Questions)
        .await;
    assert!(messages(&mut rx_c).contains(&Message::Advice(advice.clone())));

    let skip = Skip {
        id,
        reason: reason("the tests read it"),
    };
    hub.handle(&mut role, &session, Message::Skip(skip)).await;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    while advisor.seen.lock().unwrap().len() < 2 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(
        *advisor.seen.lock().unwrap(),
        [None, Some("the tests read it".to_string())]
    );
}

/// A question that came while the model loaded gets its advice when the
/// hub gets the advisor.
#[tokio::test]
async fn a_question_during_the_load_gets_its_advice_later() {
    let hub = hub_with(None);
    let (watcher, mut watched, _c) = Outbox::new();
    hub.handle(&mut Role::Client, &watcher, Message::Watch)
        .await;
    let (_role, _session, _rx, id) = ask_file(&hub, "/home/u/proj/a.rs").await;
    drain(&mut watched);
    hub.set_advisor(fake("A file of the workspace."));
    let got = wait_for(&mut watched, |m| {
        m.iter().any(|m| matches!(m, Message::Advice(_)))
    })
    .await;
    assert!(
        got.iter()
            .any(|m| matches!(m, Message::Advice(a) if a.id == id)),
        "{got:?}"
    );
}

/// A burst of questions calls the advisor at most [`ADVISOR_CALLS`] at one
/// time; each question still gets its call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_of_questions_calls_the_advisor_a_few_at_a_time() {
    use std::sync::atomic::Ordering::SeqCst;
    let hub = hub_with(None);
    let mut held = Vec::new();
    for i in 0..6 {
        held.push(ask_file(&hub, &format!("/home/u/proj/{i}.rs")).await);
    }
    let advisor = Arc::new(SlowAdvisor::default());
    hub.set_advisor(advisor.clone());
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while advisor.done.load(SeqCst) < 6 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(advisor.done.load(SeqCst), 6);
    assert!(
        advisor.most.load(SeqCst) <= ADVISOR_CALLS,
        "{}",
        advisor.most.load(SeqCst)
    );
    drop(held);
}

/// The advisor never decides: an annotation, also one that says "allow"
/// or "deny", leaves the question open, sends no verdict, and writes no
/// rule.
#[tokio::test]
async fn the_advisor_never_decides() {
    let state = tempfile::tempdir().unwrap();
    for choice in ["allow 0 it fits.", "deny 1 a secret."] {
        let hub = advised_hub(state.path(), fake(choice));
        let (_role, _session, mut rx, id) = ask_file(&hub, "/home/u/proj/a.rs").await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !messages(&mut rx)
                .iter()
                .any(|m| matches!(m, Message::Verdict(_))),
            "{choice:?}"
        );
        assert!(hub.lock().queue.question(id).is_some(), "{choice:?}");
        assert!(hub.lock().queue.advices().any(|a| a.id == id), "{choice:?}");
    }
    let dirs = pent_settings::PentDirs::from_vars(
        None,
        Some(state.path().into()),
        Some(state.path().into()),
    )
    .unwrap();
    assert!(!dirs.rules_dir().join("cargo.toml").exists());
}

/// A skip keeps its reason on the question: the session and each
/// watcher get it, and so do `pent questions` and a new watcher.
#[tokio::test]
async fn a_skip_of_the_agent_reaches_each_watcher() {
    let hub = hub_with(None);
    let (watcher, mut watched, _c) = Outbox::new();
    hub.handle(&mut Role::Client, &watcher, Message::Watch)
        .await;
    let (mut role, session, mut rx, id) = ask_port_rx(&hub, 5432).await;
    drain(&mut watched);
    let skip = Skip {
        id,
        reason: reason("the tests need the database"),
    };
    hub.handle(&mut role, &session, Message::Skip(skip.clone()))
        .await;
    assert_eq!(messages(&mut rx), [Message::Skip(skip.clone())]);
    assert_eq!(messages(&mut watched), [Message::Skip(skip.clone())]);
    // The question stays open for the human.
    assert_eq!(hub.lock().queue.len(), 1);

    let (client, mut rx_c, _cc) = Outbox::new();
    hub.handle(&mut Role::Client, &client, Message::Questions)
        .await;
    let listed = messages(&mut rx_c);
    assert!(
        matches!(&listed[..], [Message::Question(q), Message::Skip(s), Message::End] if q.id == id && *s == skip),
        "{listed:?}"
    );
    let (late, mut rx_late, _cl) = Outbox::new();
    hub.handle(&mut Role::Client, &late, Message::Watch).await;
    assert!(messages(&mut rx_late).contains(&Message::Skip(skip)));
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
    hub.expire_at(ended + super::super::queue::ORPHAN_TTL + std::time::Duration::from_secs(1));
    let all: Vec<Message> = drain(&mut watched).into_iter().flatten().collect();
    assert_eq!(all, [Message::Gone(id)]);
    assert_eq!(hub.open_questions(), 0);
}

#[tokio::test]
async fn a_watcher_that_answers_gets_rule_not_kept_before_the_verdicts() {
    let state = tempfile::tempdir().unwrap();
    let dirs = pent_settings::PentDirs::from_vars(
        None,
        Some(state.path().into()),
        Some(state.path().into()),
    )
    .unwrap();
    std::fs::create_dir_all(dirs.rules_dir()).unwrap();
    std::fs::write(dirs.rules_dir().join("cargo.toml"), "not toml [").unwrap();
    let hub = hub_with(Some(RuleStore::new(&dirs)));
    let (_role, _session, id) = ask_port(&hub, 5432).await;
    let (monitor, mut rx, _c) = Outbox::new();
    let mut role = Role::Client;
    hub.handle(&mut role, &monitor, Message::Watch).await;
    drain(&mut rx);
    let answer = Answer {
        id,
        decision: Decision::Allow,
        width: MenuIndex(0),
        scope: Scope::Remember,
        source: Source::Human,
    };
    hub.handle(&mut role, &monitor, Message::Answer(answer))
        .await;
    let all: Vec<Message> = drain(&mut rx).into_iter().flatten().collect();
    assert!(
        matches!(
            &all[..],
            [Message::Rejected(r), Message::Verdict(v)]
                if r.reason == RejectReason::RuleNotKept && v.id == id && v.scope == Scope::Run
        ),
        "{all:?}"
    );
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

fn verdict(id: u64) -> (SessionId, Verdict) {
    (
        SessionId(0),
        Verdict {
            id: QuestionId(id),
            decision: Decision::Allow,
            target: Target::Localhost(NonZeroU16::MIN),
            scope: Scope::Run,
            source: Source::Human,
        },
    )
}

#[test]
fn the_client_gets_an_end_when_its_question_went_or_its_rule_was_not_kept() {
    use Scope::{Remember, Run};
    let id = QuestionId(1);
    let with = [verdict(0), verdict(1)];
    let without = [verdict(0)];
    assert_eq!(answer_end(id, &with, Run, Run), AnswerEnd::Verdicts);
    assert_eq!(
        answer_end(id, &with, Remember, Remember),
        AnswerEnd::Verdicts
    );
    assert_eq!(answer_end(id, &with, Remember, Run), AnswerEnd::NotKept);
    assert_eq!(
        answer_end(id, &without, Remember, Remember),
        AnswerEnd::GoneButKept
    );
    assert_eq!(answer_end(id, &without, Remember, Run), AnswerEnd::Gone);
    assert_eq!(answer_end(id, &without, Run, Run), AnswerEnd::Gone);
    assert_eq!(answer_end(id, &[], Run, Run), AnswerEnd::Gone);
}
