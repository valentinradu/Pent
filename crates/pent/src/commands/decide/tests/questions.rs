//! The tests of the questions to pentd: the context of a question, the
//! answers, the deadlines and the late answers.

use super::*;

#[test]
fn the_history_of_a_program_survives_a_flood_of_another() {
    let mut recent = Recent::default();
    recent.record("cargo", &read("/home/u/a"), Decision::Allow);
    for i in 0..1000 {
        recent.record("rustc", &read(&format!("/home/u/r{i}")), Decision::Allow);
    }
    // A repeat of the newest decision adds nothing.
    recent.record("cargo", &read("/home/u/a"), Decision::Allow);
    assert_eq!(recent.of("cargo").len(), 1);
    let rustc = recent.of("rustc");
    assert_eq!(rustc.len(), pent_rules::MAX_EARLIER);
    assert_eq!(
        rustc.last().map(|e| e.request.clone()),
        Some(read("/home/u/r999"))
    );
    // Above the limit of programs, the program with the oldest last
    // decision goes: cargo stays busy, so rustc goes.
    for i in 0..MAX_PROGRAMS.saturating_sub(1) {
        recent.record(&format!("p{i}"), &read("/home/u/a"), Decision::Deny);
        recent.record("cargo", &read(&format!("/home/u/c{i}")), Decision::Allow);
    }
    assert!(recent.of("rustc").is_empty());
    assert!(!recent.of("cargo").is_empty());
    assert_eq!(recent.by_program.len(), MAX_PROGRAMS);
    assert_eq!(recent.order.len(), MAX_PROGRAMS);
}

#[test]
fn only_the_first_question_of_a_waiting_request_reads_its_facts() {
    let chain = Decider::new(set(vec![]), set(vec![]), classes(), None);
    chain
        .recent
        .lock()
        .unwrap()
        .record("cargo", &read("/home/u/x"), Decision::Allow);
    let caller = Caller::named("cargo");
    let request = read("/home/u/y");
    let (first, mark) = chain.context_of(&caller, &request, Class::Normal);
    assert!(!first.is_empty() && mark.is_some());
    // While the first question waits, a second one has no facts.
    let (second, none) = chain.context_of(&caller, &request, Class::Normal);
    assert!(second.is_empty() && none.is_none());
    drop(mark);
    let (again, mark) = chain.context_of(&caller, &request, Class::Normal);
    assert!(!again.is_empty());
    drop(mark);
    // pentd refuses an access of the pent class: no facts.
    let (pent, _mark) = chain.context_of(&caller, &read("/home/u/z"), Class::Pent);
    assert!(pent.is_empty());
}

/// The context of a question holds the earlier accesses of the same
/// program in the run, the newest last, and no access of another
/// program.
#[tokio::test]
async fn a_question_has_the_earlier_accesses_of_its_program() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let (mut seen, _task) = fake_pentd(theirs, None);
    let session = Session::over_stream(ours);
    let chain = Decider::new(set(vec![]), set(vec![]), classes(), Some(session));
    let fs = |name: &str, path: &str, outcome: Outcome| WatchEvent::Fs {
        op: FsOp::Read,
        path: PathBuf::from(path),
        process: ProcessInfo {
            pid: 3,
            name: name.to_string(),
        },
        outcome,
    };
    chain.report_watch(&fs("cargo", "/home/u/.cargo/config.toml", Outcome::Allowed));
    chain.report_watch(&fs("rustc", "/home/u/src/lib.rs", Outcome::Allowed));
    chain.report_watch(&fs("cargo", "/home/u/.ssh/id", Outcome::Denied));
    let decided = chain
        .decide(
            &Caller::named("cargo"),
            read("/home/u/.cargo/registry/x"),
            Duration::from_millis(100),
        )
        .await;
    assert!(decided.is_refusal(), "{decided:?}");
    chain.flush().await;
    drop(chain);
    let mut context = None;
    while let Some(message) = seen.recv().await {
        if let Message::Ask(ask) = message {
            context = Some(ask.context);
        }
    }
    let Some(context) = context else {
        panic!("pentd got no ask");
    };
    let earlier: Vec<(Request, Decision)> = context
        .earlier()
        .iter()
        .map(|e| (e.request.clone(), e.decision))
        .collect();
    assert_eq!(
        earlier,
        vec![
            (read("/home/u/.cargo/config.toml"), Decision::Allow),
            (read("/home/u/.ssh/id"), Decision::Deny),
        ]
    );
    // A caller with no process has no chain.
    assert!(context.chain().is_empty() && context.cwd().is_none());
}

#[tokio::test]
async fn an_answer_decides_and_covers_the_rest_of_its_width() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let wide = Target::Domain("**.example.com".parse().unwrap());
    let (mut seen, _task) = fake_pentd(theirs, Some((Decision::Allow, wide, Scope::Run)));
    let session = Session::over_stream(ours);
    let chain = Decider::new(set(vec![]), set(vec![]), classes(), Some(session));
    let first = chain
        .decide(
            &Caller::named("curl"),
            domain("api.example.com"),
            pent_rules::PROXY_DEADLINE,
        )
        .await;
    let answer = DecidedBy::Answer {
        question: pent_rules::QuestionId(10),
        decision: Decision::Allow,
    };
    assert_eq!(first, answer);
    // The same width needs no new question.
    let second = chain
        .decide(
            &Caller::named("curl"),
            domain("cdn.example.com"),
            pent_rules::PROXY_DEADLINE,
        )
        .await;
    assert_eq!(second, answer);
    // The hook sends no event: the proxy sends one for each
    // connection, and it takes the cause of the hook.
    let dns = |name: &str| WatchEvent::Dns {
        name: name.to_string(),
        qtype: "A".to_string(),
        outcome: Outcome::Allowed,
    };
    chain.report_watch(&dns("api.example.com"));
    chain.report_watch(&dns("cdn.example.com"));
    chain.flush().await;
    drop(chain);
    let mut asks = 0;
    let mut events = Vec::new();
    while let Some(message) = seen.recv().await {
        match message {
            Message::Ask(ask) => {
                asks += 1;
                assert_eq!(ask.key, key());
                assert_eq!(ask.program, "curl");
            }
            Message::Event(event) => events.push(event),
            other => panic!("pentd must not get {other:?}"),
        }
    }
    assert_eq!(asks, 1);
    let got: Vec<(Request, DecidedBy)> = events
        .into_iter()
        .map(|e| (e.request, e.decided_by))
        .collect();
    assert_eq!(
        got,
        vec![
            (domain("api.example.com"), answer),
            (domain("cdn.example.com"), answer),
        ]
    );
}

#[tokio::test]
async fn a_deadline_names_its_question() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let (mut seen, _task) = fake_pentd(theirs, None);
    let session = Session::over_stream(ours);
    let chain = Decider::new(set(vec![]), set(vec![]), classes(), Some(session));
    let deadline = DecidedBy::Deadline {
        question: pent_rules::QuestionId(10),
    };
    assert_eq!(
        chain
            .decide(
                &Caller::named("curl"),
                domain("slow.org"),
                Duration::from_millis(300)
            )
            .await,
        deadline
    );
    // No answer came, so the next access asks again.
    assert_eq!(chain.known(&domain("slow.org")), None);
    // The refusal of the proxy names the question. A second refusal
    // with no hook decision names the base.
    let refused = WatchEvent::Dns {
        name: "slow.org".to_string(),
        qtype: "A".to_string(),
        outcome: Outcome::Denied,
    };
    chain.report_watch(&refused);
    chain.report_watch(&refused);
    chain.flush().await;
    drop(chain);
    let mut causes = Vec::new();
    while let Some(message) = seen.recv().await {
        if let Message::Event(e) = message {
            causes.push(e.decided_by);
        }
    }
    assert_eq!(causes, vec![deadline, DecidedBy::Base(Decision::Deny)]);
}

/// The verdict of a question comes after the deadline of its access
/// (as at the 4 s of DNS). The next access of the same width gets the
/// answer, and pentd gets no new question.
#[tokio::test]
async fn a_late_answer_applies_to_the_next_access() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let (read, mut write) = theirs.into_split();
    let asks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = std::sync::Arc::clone(&asks);
    tokio::spawn(async move {
        let mut lines = BufReader::new(read).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let Ok(Message::Ask(ask)) = Message::decode_line(&line) else {
                continue;
            };
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let id = QuestionId(7);
            let numbered = Message::Question(Question { id, ask });
            let line = numbered.encode_line().unwrap();
            write.write_all(line.as_bytes()).await.unwrap();
            // The human answers after the deadline of the access.
            tokio::time::sleep(Duration::from_millis(400)).await;
            let verdict = Message::Verdict(Verdict {
                id,
                decision: Decision::Allow,
                target: Target::Domain("**.late.example".parse().unwrap()),
                scope: Scope::Run,
                source: Source::Human,
            });
            write
                .write_all(verdict.encode_line().unwrap().as_bytes())
                .await
                .unwrap();
        }
    });
    let session = Session::over_stream(ours);
    let chain = Decider::new(set(vec![]), set(vec![]), classes(), Some(session));
    assert_eq!(
        chain
            .decide(
                &Caller::named("dig"),
                domain("a.late.example"),
                Duration::from_millis(100)
            )
            .await,
        DecidedBy::Deadline {
            question: QuestionId(7)
        }
    );
    tokio::time::sleep(Duration::from_millis(700)).await;
    let answer = DecidedBy::Answer {
        question: QuestionId(7),
        decision: Decision::Allow,
    };
    assert_eq!(
        chain
            .decide(
                &Caller::named("dig"),
                domain("b.late.example"),
                Duration::from_millis(100)
            )
            .await,
        answer
    );
    assert_eq!(asks.load(std::sync::atomic::Ordering::SeqCst), 1);
}
