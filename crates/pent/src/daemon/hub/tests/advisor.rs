//! The tests of the advisor in pentd: the rules that it reads, its calls,
//! and its advice, which never decides by itself.

use super::super::advisor::advisor_rules;
use super::*;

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

/// An advisor for the tests: it gives `note` and keeps the reason of the
/// agent of each case.
struct FakeAdvisor {
    recommendation: pent_rules::Decision,
    note: pent_rules::AdvisorNote,
    seen: std::sync::Mutex<Vec<Option<String>>>,
}

impl crate::advisor::Advisor for FakeAdvisor {
    fn annotate(
        &self,
        case: &crate::advisor::advice::Case<'_>,
    ) -> Result<crate::advisor::advice::Opinion, crate::advisor::AdvisorError> {
        self.seen
            .lock()
            .unwrap()
            .push(case.reason.map(|r| r.as_str().to_string()));
        Ok(crate::advisor::advice::Opinion {
            recommendation: self.recommendation,
            note: self.note.clone(),
        })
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
    ) -> Result<crate::advisor::advice::Opinion, crate::advisor::AdvisorError> {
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
    fake_with(pent_rules::Decision::Allow, note)
}

/// A fake advisor that recommends `recommendation` with the note `note`.
fn fake_with(recommendation: pent_rules::Decision, note: &str) -> Arc<FakeAdvisor> {
    Arc::new(FakeAdvisor {
        recommendation,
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
        deadline: None,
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

/// The advisor never decides by itself: a recommendation of allow or of
/// deny leaves the question open, sends no verdict, and writes no rule.
#[tokio::test]
async fn the_advisor_never_decides() {
    let state = tempfile::tempdir().unwrap();
    for (choice, note) in [
        (pent_rules::Decision::Allow, "it fits."),
        (pent_rules::Decision::Deny, "a secret."),
    ] {
        let hub = advised_hub(state.path(), fake_with(choice, note));
        let (_role, _session, mut rx, id) = ask_file(&hub, "/home/u/proj/a.rs").await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !messages(&mut rx)
                .iter()
                .any(|m| matches!(m, Message::Verdict(_))),
            "{choice:?}"
        );
        assert!(hub.lock().queue.question(id).is_some(), "{choice:?}");
        assert!(
            hub.lock()
                .queue
                .advices()
                .any(|a| a.id == id && a.recommendation == Some(choice)),
            "{choice:?}"
        );
    }
    let dirs = pent_settings::PentDirs::from_vars(
        None,
        Some(state.path().into()),
        Some(state.path().into()),
    )
    .unwrap();
    assert!(!dirs.rules_dir().join("cargo.toml").exists());
}
