//! The tests of the order of the chain and of its answers: the pent
//! class, the flags, the rules, the answers and the sensitive accesses.

use super::*;

#[test]
fn a_sensitive_access_names_its_exact_answer() {
    let chain = Decider::new(set(vec![]), set(vec![]), classes(), None);
    {
        let mut answers = chain.answers.lock().unwrap();
        answers.rules.rules.push(file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/.ssh")),
            Decision::Allow,
        ));
        answers.questions.push(QuestionId(3));
        answers.rules.rules.push(file(
            FileKind::Read,
            PathWidth::Exact(path("/home/u/.ssh/id_ed25519")),
            Decision::Allow,
        ));
        answers.questions.push(QuestionId(5));
    }
    assert_eq!(
        chain.known(&read("/home/u/.ssh/id_ed25519")),
        Some(DecidedBy::Answer {
            question: QuestionId(5),
            decision: Decision::Allow
        })
    );
    // A normal path names the wide answer.
    assert_eq!(
        chain.known(&read("/home/u/.ssh/known_hosts.d/x")),
        Some(DecidedBy::Answer {
            question: QuestionId(3),
            decision: Decision::Allow
        })
    );
}

/// The answers keep each question one time, and the cause of a
/// decision is the first answer that covers the access with that
/// decision. Many answers stay quick: no step is quadratic.
#[test]
fn many_answers_keep_each_question_once_and_name_the_cause() {
    let chain = Decider::new(set(vec![]), set(vec![]), classes(), None);
    let verdict = |id: u64, width: PathWidth, decision: Decision| Verdict {
        id: QuestionId(id),
        decision,
        target: Target::File {
            kind: FileKind::Read,
            width,
        },
        scope: Scope::Run,
        source: Source::Human,
    };
    let started = std::time::Instant::now();
    {
        let mut answers = chain.answers.lock().unwrap();
        answers.keep(&verdict(
            1,
            PathWidth::Subtree(path("/home/u/p")),
            Decision::Allow,
        ));
        answers.keep(&verdict(
            2,
            PathWidth::Exact(path("/home/u/p/x")),
            Decision::Deny,
        ));
        for id in 3..5_003 {
            let width = PathWidth::Exact(path(&format!("/home/u/many/{id}")));
            answers.keep(&verdict(id, width.clone(), Decision::Allow));
            // A verdict that comes again is no new answer.
            answers.keep(&verdict(id, width, Decision::Allow));
        }
        assert_eq!(answers.questions.len(), 5_002);
        assert_eq!(answers.rules.rules.len(), 5_002);
    }
    // The exact deny wins, and it is the cause.
    assert_eq!(
        chain.known(&read("/home/u/p/x")),
        Some(DecidedBy::Answer {
            question: QuestionId(2),
            decision: Decision::Deny
        })
    );
    assert_eq!(
        chain.known(&read("/home/u/p/y")),
        Some(DecidedBy::Answer {
            question: QuestionId(1),
            decision: Decision::Allow
        })
    );
    for id in (3..5_003).step_by(97) {
        assert_eq!(
            chain.known(&read(&format!("/home/u/many/{id}"))),
            Some(DecidedBy::Answer {
                question: QuestionId(id),
                decision: Decision::Allow
            })
        );
    }
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
}

/// A question of the supervisor gets a deny, not a panic, when the
/// runtime of `pent run` stops while the question waits.
#[test]
fn a_question_of_the_supervisor_ends_with_a_deny_when_the_runtime_stops() {
    use pent_sandbox::AccessDecider as _;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    // A pentd that takes the question and never answers.
    let (session, theirs) = runtime.block_on(async {
        let (ours, theirs) = UnixStream::pair().unwrap();
        (Session::over_stream(ours), theirs)
    });
    let sandbox = SandboxDecider {
        decider: std::sync::Arc::new(Decider::new(
            set(vec![]),
            set(vec![]),
            classes(),
            Some(session),
        )),
        runtime: runtime.handle().clone(),
        limit: None,
    };
    let worker = std::thread::spawn(move || {
        sandbox.decide(
            &Caller::named("cargo"),
            Request::UnixSocket(path("/run/x.sock")),
            &pent_sandbox::Waiter::patient(),
        )
    });
    std::thread::sleep(Duration::from_millis(300));
    runtime.shutdown_timeout(Duration::from_secs(1));
    let decision = worker.join();
    drop(theirs);
    assert!(
        matches!(decision, Ok(Some(Decision::Deny))),
        "the worker must end with a deny: {decision:?}"
    );
}

/// A deny answer of any width refuses a sensitive access at once and
/// names its question: the user refused it already.
#[test]
fn a_wide_deny_answer_decides_a_sensitive_access() {
    let chain = Decider::new(set(vec![]), set(vec![]), classes(), None);
    {
        let mut answers = chain.answers.lock().unwrap();
        answers.rules.rules.push(file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/.ssh")),
            Decision::Deny,
        ));
        answers.questions.push(QuestionId(7));
    }
    assert_eq!(
        chain.known(&read("/home/u/.ssh/id_ed25519")),
        Some(DecidedBy::Answer {
            question: QuestionId(7),
            decision: Decision::Deny
        })
    );
}

#[test]
fn only_an_exact_rule_allows_a_sensitive_access() {
    let key_file = "/home/u/.ssh/id_ed25519";
    let wide = set(vec![file(
        FileKind::Read,
        PathWidth::Subtree(path("/home/u/.ssh")),
        Decision::Allow,
    )]);
    let chain = Decider::new(set(vec![]), wide, classes(), None);
    assert_eq!(chain.known(&read(key_file)), None);
    // A normal path below the same subtree needs no exact rule.
    assert_eq!(
        chain.known(&read("/home/u/.ssh/known_hosts.d/x")),
        Some(DecidedBy::Rule(Decision::Allow))
    );
    let exact = set(vec![
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/.ssh")),
            Decision::Allow,
        ),
        file(
            FileKind::Read,
            PathWidth::Exact(path(key_file)),
            Decision::Allow,
        ),
    ]);
    let chain = Decider::new(set(vec![]), exact, classes(), None);
    assert_eq!(
        chain.known(&read(key_file)),
        Some(DecidedBy::Rule(Decision::Allow))
    );
    // A wide deny refuses a sensitive access.
    let deny = set(vec![file(
        FileKind::Read,
        PathWidth::Subtree(path("/home/u/.ssh")),
        Decision::Deny,
    )]);
    let chain = Decider::new(set(vec![]), deny, classes(), None);
    assert_eq!(
        chain.known(&read(key_file)),
        Some(DecidedBy::Rule(Decision::Deny))
    );
}

/// The list of refusals for the agent is only information: a full
/// list, far past its limit, changes no decision of the chain, and the
/// list counts the refusals that left it.
#[test]
fn a_full_list_of_refusals_changes_no_decision() {
    let rules = set(vec![
        rule(Target::Domain("a.org".parse().unwrap()), Decision::Allow),
        rule(Target::Domain("b.org".parse().unwrap()), Decision::Deny),
    ]);
    let chain = Decider::new(set(vec![]), rules, classes(), None);
    let probes = [
        domain("a.org"),
        domain("b.org"),
        domain("c.org"),
        read("/home/u/x"),
        read("/home/u/.config/pent/pent.toml"),
    ];
    let before: Vec<Option<DecidedBy>> = probes.iter().map(|r| chain.known(r)).collect();
    let total = crate::agent::MAX_DENIALS * 2;
    for i in 0..total {
        chain.report(
            "cat",
            read(&format!("/home/u/{i}")),
            DecidedBy::Base(Decision::Deny),
        );
    }
    // The refusals of the probes themselves go into the list too.
    for probe in &probes {
        chain.report("cat", probe.clone(), DecidedBy::Base(Decision::Deny));
    }
    let after: Vec<Option<DecidedBy>> = probes.iter().map(|r| chain.known(r)).collect();
    assert_eq!(before, after);
    let (list, dropped) = chain.agent_denials();
    assert_eq!(list.len(), crate::agent::MAX_DENIALS);
    let added = u64::try_from(total + probes.len()).unwrap();
    let kept = u64::try_from(list.len()).unwrap();
    assert_eq!(dropped, added - kept);
}

/// A program may make a missing `~/.config` or `~/.local/share`: the
/// directory holds a directory of pent, but its write is not hidden,
/// so a flag allows it and else a question asks. The files of pent
/// below it stay hidden.
#[test]
fn a_missing_parent_of_a_directory_of_pent_can_be_made() {
    let write = |p: &str| Request::File {
        kind: FileKind::Write,
        path: path(p),
    };
    let flags = set(vec![file(
        FileKind::Write,
        PathWidth::Subtree(path("/home/u")),
        Decision::Allow,
    )]);
    let chain = Decider::new(flags, set(vec![]), classes(), None);
    for dir in ["/home/u/.config", "/home/u/.local", "/home/u/.local/share"] {
        assert_eq!(
            chain.known(&write(dir)),
            Some(DecidedBy::Flag(Decision::Allow)),
            "{dir}"
        );
    }
    assert_eq!(
        chain.known(&write("/home/u/.config/pent/rules/x.toml")),
        Some(DecidedBy::Hidden)
    );
    let none = Decider::new(set(vec![]), set(vec![]), classes(), None);
    assert_eq!(none.known(&write("/home/u/.config")), None, "a question");
}

#[test]
fn the_chain_asks_the_pent_class_then_the_flags_then_the_rules() {
    let flags = set(vec![
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u")),
            Decision::Allow,
        ),
        rule(Target::Domain("a.org".parse().unwrap()), Decision::Allow),
    ]);
    let rules = set(vec![
        rule(Target::Domain("a.org".parse().unwrap()), Decision::Deny),
        rule(Target::Domain("b.org".parse().unwrap()), Decision::Deny),
    ]);
    let chain = Decider::new(flags, rules, classes(), None);
    assert_eq!(
        chain.known(&read("/home/u/.local/state/pent/rules/cargo.toml")),
        Some(DecidedBy::Hidden)
    );
    assert_eq!(
        chain.known(&Request::UnixSocket(path("/home/u/.config/pent/x.sock"))),
        Some(DecidedBy::Base(Decision::Deny))
    );
    assert_eq!(
        chain.known(&read("/home/u/a.txt")),
        Some(DecidedBy::Flag(Decision::Allow))
    );
    assert_eq!(
        chain.known(&domain("a.org")),
        Some(DecidedBy::Flag(Decision::Allow))
    );
    assert_eq!(
        chain.known(&domain("b.org")),
        Some(DecidedBy::Rule(Decision::Deny))
    );
    assert_eq!(chain.known(&domain("c.org")), None);
}

#[tokio::test]
async fn without_pentd_an_open_access_is_a_refusal_of_the_base() {
    let chain = Decider::new(set(vec![]), set(vec![]), classes(), None);
    assert_eq!(
        chain
            .decide(&Caller::named("curl"), domain("c.org"), None)
            .await,
        DecidedBy::Base(Decision::Deny)
    );
}

/// A default of the global layer decides an access that no rule names: a
/// deny refuses with no question, and `ask` asks. A flag still comes first.
#[test]
fn a_default_of_the_global_layer_decides_with_no_rule() {
    let mut rules = set(vec![]);
    rules
        .defaults
        .set(pent_rules::Area::Network, Some(PolicyVerdict::Deny));
    rules
        .defaults
        .set(pent_rules::Area::Localhost, Some(PolicyVerdict::Ask));
    let flags = set(vec![rule(
        Target::Domain("ok.example".parse().unwrap()),
        Decision::Allow,
    )]);
    let chain = Decider::new(flags, rules, classes(), None);
    assert_eq!(
        chain.known(&domain("x.example")),
        Some(DecidedBy::Rule(Decision::Deny))
    );
    assert_eq!(
        chain.known(&domain("ok.example")),
        Some(DecidedBy::Flag(Decision::Allow))
    );
    let port = Request::Localhost(NonZeroU16::new(5432).unwrap());
    assert_eq!(chain.known(&port), None, "a question");
}
