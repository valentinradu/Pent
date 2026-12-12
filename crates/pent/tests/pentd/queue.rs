//! The queue of pentd: the questions, the answers, the rules that the
//! answers write, and the watchers.

use std::io::BufRead as _;
use std::time::{Duration, Instant};

use pent_rules::{
    Answer, Decision, Hold, MenuIndex, Message, QuestionId, RejectReason, Rejected, Scope, Source,
};

use crate::common;
use crate::common::e2e::TestResult;
use crate::support::{pentd, wait_exit, Runtime, WAIT};
use crate::wire::{port_ask, read_ask, Client};

fn answer(id: QuestionId, width: u16, scope: Scope) -> Answer {
    Answer {
        id,
        decision: Decision::Allow,
        width: MenuIndex(width),
        scope,
        source: Source::Human,
    }
}

#[test]
fn an_answer_reaches_the_session_the_watcher_and_the_rule_file() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let _pentd = pentd(&rt, state.path(), &["daemon"])?;
    assert!(rt.wait_for_socket());

    let mut session = Client::session(&rt, "cargo")?;
    session.send(Message::Ask(port_ask(5432)?))?;
    let question = match session.recv()? {
        Message::Question(q) => q,
        other => return Err(format!("{other:?}").into()),
    };
    // pentd gives the key of the session, not the key of the ask.
    assert_eq!(question.ask.key.as_str(), "cargo");

    let mut watcher = Client::connect(&rt)?;
    watcher.send(Message::Watch)?;
    assert!(matches!(watcher.recv()?, Message::Question(q) if q.id == question.id));

    let mut answerer = Client::connect(&rt)?;
    answerer.send(Message::Answer(answer(question.id, 0, Scope::Remember)))?;
    for client in [&mut answerer, &mut session, &mut watcher] {
        match client.recv()? {
            Message::Verdict(v) => {
                assert_eq!(v.id, question.id);
                assert_eq!(v.decision, Decision::Allow);
                assert_eq!(v.target, question.ask.menu[0]);
            }
            other => return Err(format!("{other:?}").into()),
        }
    }

    // pentd wrote the rule.
    let file = state.path().join("pent/rules/cargo.toml");
    let deadline = Instant::now() + WAIT;
    while !file.exists() {
        assert!(Instant::now() < deadline, "pentd wrote no rule");
        std::thread::sleep(Duration::from_millis(20));
    }
    let text = std::fs::read_to_string(&file)?;
    let set = pent_rules::RuleSet::from_toml("cargo".parse()?, &text, None)?;
    assert_eq!(set.rules.len(), 1, "{text}");
    assert!(text.contains("[localhost]\nallow = [\n"), "{text}");
    assert!(text.contains("5432,"), "{text}");
    Ok(())
}

/// `remember here` writes the rule with the workspace of the run of the
/// question. A run with no workspace keeps no rule for it. A rule of
/// each workspace for the same target keeps the rule of the workspace.
#[test]
fn remember_here_writes_the_workspace_of_the_run() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let _pentd = pentd(&rt, state.path(), &["daemon"])?;
    assert!(rt.wait_for_socket());
    let file = state.path().join("pent/rules/cargo.toml");
    let wait_for = |needle: &str| -> Result<String, common::e2e::BoxError> {
        let deadline = Instant::now() + WAIT;
        loop {
            let text = std::fs::read_to_string(&file).unwrap_or_default();
            if text.contains(needle) {
                return Ok(text);
            }
            if Instant::now() > deadline {
                return Err(format!("no {needle} in the rules: {text}").into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    };

    let mut here = Client::session_in(&rt, "cargo", Some("/srv/app"))?;
    let id = here.ask(port_ask(5432)?)?;
    let mut client = Client::connect(&rt)?;
    client.send(Message::Answer(answer(id, 0, Scope::RememberHere)))?;
    match client.recv()? {
        Message::Verdict(v) => assert_eq!(v.scope, Scope::RememberHere),
        other => return Err(format!("{other:?}").into()),
    }
    let text = wait_for("[workspace.\"/srv/app\".localhost]")?;
    assert!(text.contains("5432,"), "{text}");

    // A run with no workspace: the answer holds for this run only.
    let mut nowhere = Client::session(&rt, "cargo")?;
    let id = nowhere.ask(port_ask(6379)?)?;
    client.send(Message::Answer(answer(id, 0, Scope::RememberHere)))?;
    match client.recv()? {
        Message::Rejected(r) => assert_eq!(r.reason, RejectReason::RuleNotKept),
        other => return Err(format!("{other:?}").into()),
    }
    match client.recv()? {
        Message::Verdict(v) => assert_eq!(v.scope, Scope::Run),
        other => return Err(format!("{other:?}").into()),
    }

    // The session gets the verdict of its question too.
    assert!(matches!(nowhere.recv()?, Message::Verdict(v) if v.scope == Scope::Run));

    // A rule of each workspace for port 5432 keeps the rule of
    // /srv/app.
    let id = nowhere.ask(port_ask(5432)?)?;
    client.send(Message::Answer(answer(id, 0, Scope::Remember)))?;
    match client.recv()? {
        Message::Verdict(v) => assert_eq!(v.scope, Scope::Remember),
        other => return Err(format!("{other:?}").into()),
    }
    let deadline = Instant::now() + WAIT;
    let text = loop {
        let text = std::fs::read_to_string(&file)?;
        if text.matches("5432,").count() == 2 || Instant::now() > deadline {
            break text;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(text.matches("5432,").count(), 2, "{text}");
    assert_eq!(text.matches("[workspace.").count(), 1, "{text}");
    assert!(!text.contains("6379"), "{text}");
    Ok(())
}

#[test]
fn pentd_refuses_a_bad_answer_and_a_message_of_the_wrong_role() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let _pentd = pentd(&rt, state.path(), &["daemon"])?;
    assert!(rt.wait_for_socket());
    let mut session = Client::session(&rt, "cargo")?;
    let id = session.ask(port_ask(5432)?)?;

    let rejected =
        |client: &mut Client, message: Message| -> Result<Rejected, common::e2e::BoxError> {
            client.send(message)?;
            match client.recv()? {
                Message::Rejected(r) => Ok(r),
                other => Err(format!("pentd sent {other:?}").into()),
            }
        };
    // A session cannot answer, also its own question.
    let r = rejected(&mut session, Message::Answer(answer(id, 0, Scope::Run)))?;
    assert_eq!(r.reason, RejectReason::NotPermitted);

    // A session cannot watch the questions of other runs.
    let r = rejected(&mut session, Message::Watch)?;
    assert_eq!(r.reason, RejectReason::NotPermitted);

    // A hold is only the first message: a watcher never becomes a
    // session, so it cannot ask, and it gets no verdict of its own.
    let mut watcher = Client::connect(&rt)?;
    watcher.send(Message::Watch)?;
    assert!(matches!(watcher.recv()?, Message::Question(q) if q.id == id));
    let hold = Message::Hold(Hold::Run {
        workspace: None,
        key: "cargo".parse()?,
        command: vec![],
        home: None,
    });
    let r = rejected(&mut watcher, hold)?;
    assert_eq!(r.reason, RejectReason::NotPermitted);
    let r = rejected(&mut watcher, Message::Ask(port_ask(81)?))?;
    assert_eq!(r.reason, RejectReason::NotPermitted);

    let mut client = Client::connect(&rt)?;
    let r = rejected(&mut client, Message::Ask(port_ask(80)?))?;
    assert_eq!(r.reason, RejectReason::NotPermitted);
    let r = rejected(
        &mut client,
        Message::Answer(answer(QuestionId(999), 0, Scope::Run)),
    )?;
    assert_eq!(r.reason, RejectReason::UnknownQuestion);
    let r = rejected(&mut client, Message::Answer(answer(id, 1, Scope::Run)))?;
    assert_eq!(r.reason, RejectReason::BadWidth);
    let mut agent = answer(id, 0, Scope::Remember);
    agent.source = Source::Agent;
    let r = rejected(&mut client, Message::Answer(agent))?;
    assert_eq!(r.reason, RejectReason::NotHuman);

    // The question is still open, and pentd wrote no rule.
    client.send(Message::Answer(answer(id, 0, Scope::Run)))?;
    assert!(matches!(client.recv()?, Message::Verdict(v) if v.id == id));
    assert!(!state.path().join("pent/rules/cargo.toml").exists());
    Ok(())
}

#[test]
fn one_wide_answer_resolves_each_question_inside_its_width() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let _pentd = pentd(&rt, state.path(), &["daemon"])?;
    assert!(rt.wait_for_socket());
    let mut session = Client::session(&rt, "cargo")?;
    let a = session.ask(read_ask("/home/u/reg/a", "/home/u/reg")?)?;
    let b = session.ask(read_ask("/home/u/reg/b", "/home/u/reg")?)?;
    let c = session.ask(read_ask("/home/u/other/c", "/home/u/other")?)?;
    let mut client = Client::connect(&rt)?;
    client.send(Message::Answer(answer(a, 1, Scope::Run)))?;
    let mut got = Vec::new();
    for _ in 0..2 {
        match session.recv()? {
            Message::Verdict(v) => got.push(v.id),
            other => return Err(format!("{other:?}").into()),
        }
    }
    // The verdicts come in the order of the asks.
    assert_eq!(got, vec![a, b]);
    // `c` is still open: an answer to it works.
    client.send(Message::Answer(answer(c, 0, Scope::Run)))?;
    let mut ids = Vec::new();
    for _ in 0..3 {
        if let Message::Verdict(v) = client.recv()? {
            ids.push(v.id);
        }
    }
    assert_eq!(ids, vec![a, b, c]);
    Ok(())
}

#[test]
fn a_late_answer_becomes_a_rule_and_the_open_question_keeps_pentd_alive() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let mut pentd = pentd(&rt, state.path(), &["daemon", "--spawned"])?;
    let mut session = loop {
        if let Ok(client) = Client::session(&rt, "psql") {
            break client;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let id = session.ask(port_ask(5432)?)?;
    // The run ends before an answer; the deadline passed in `pent run`.
    drop(session);
    std::thread::sleep(Duration::from_millis(600));
    assert!(
        pentd.0.try_wait()?.is_none(),
        "the open question must keep pentd alive"
    );

    let mut client = Client::connect(&rt)?;
    client.send(Message::Answer(answer(id, 0, Scope::Remember)))?;
    assert!(matches!(client.recv()?, Message::Verdict(v) if v.id == id));
    drop(client);
    let file = state.path().join("pent/rules/psql.toml");
    let text = std::fs::read_to_string(&file)?;
    assert!(text.contains("[localhost]\nallow = [\n"), "{text}");
    assert!(text.contains("5432,"), "{text}");

    // With no hold and no open question, pentd stops.
    let status = wait_exit(&mut pentd.0, WAIT)?;
    assert!(status.is_some_and(|s| s.success()), "{status:?}");
    Ok(())
}

#[test]
fn a_question_too_long_for_one_line_is_refused_and_the_numbers_stay_true() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let _pentd = pentd(&rt, state.path(), &["daemon"])?;
    assert!(rt.wait_for_socket());
    // The longest key: pentd puts it in the question.
    let mut session = Client::session(&rt, &"k".repeat(64))?;

    // An ask just below the limit: its question is longer, because
    // pentd adds the number and the key.
    let mut long = port_ask(5432)?;
    long.key = "x".parse()?;
    let base = Message::Ask(long.clone()).encode_line()?.len();
    long.program = "a".repeat(pent_rules::MAX_LINE_LEN - 10 - base);
    assert!(Message::Ask(long.clone()).encode_line().is_ok());
    session.send(Message::Ask(long))?;
    match session.recv()? {
        Message::Rejected(r) => {
            assert_eq!(r.id, None);
            assert_eq!(r.reason, RejectReason::TooLong);
        }
        other => return Err(format!("{other:?}").into()),
    }
    // The next ask gets its own number, and its answer reaches it.
    let id = session.ask(port_ask(80)?)?;
    let mut client = Client::connect(&rt)?;
    client.send(Message::Answer(answer(id, 0, Scope::Run)))?;
    assert!(matches!(session.recv()?, Message::Verdict(v) if v.id == id));
    Ok(())
}

#[test]
fn a_rule_that_pentd_cannot_write_gives_a_verdict_for_this_run_and_an_error() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    // The user broke the rule file by hand.
    let rules = state.path().join("pent/rules");
    std::fs::create_dir_all(&rules)?;
    std::fs::write(rules.join("cargo.toml"), "this is not toml [")?;
    let _pentd = pentd(&rt, state.path(), &["daemon"])?;
    assert!(rt.wait_for_socket());
    let mut session = Client::session(&rt, "cargo")?;
    let id = session.ask(read_ask("/home/u/reg/a", "/home/u/reg")?)?;
    // Another run of the same key waits inside the width.
    let mut other = Client::session(&rt, "cargo")?;
    let other_id = other.ask(read_ask("/home/u/reg/b", "/home/u/reg")?)?;
    let mut client = Client::connect(&rt)?;
    client.send(Message::Answer(answer(id, 1, Scope::Remember)))?;
    // The error comes before the verdicts, so a client that waits for
    // one verdict sees it.
    match client.recv()? {
        Message::Rejected(r) => {
            assert_eq!(r.id, Some(id));
            assert_eq!(r.reason, RejectReason::RuleNotKept);
        }
        other => return Err(format!("{other:?}").into()),
    }
    match client.recv()? {
        Message::Verdict(v) => assert_eq!(v.scope, Scope::Run),
        other => return Err(format!("{other:?}").into()),
    }
    match session.recv()? {
        Message::Verdict(v) => assert_eq!(v.scope, Scope::Run),
        other => return Err(format!("{other:?}").into()),
    }
    assert_eq!(
        std::fs::read_to_string(rules.join("cargo.toml"))?,
        "this is not toml ["
    );
    // The answer holds only for the run of the question, as `run`
    // does: the other run still waits, and its question is open.
    other
        .write
        .set_read_timeout(Some(Duration::from_millis(500)))?;
    assert!(other.recv().is_err(), "the other run got a verdict");
    client.send(Message::Answer(answer(other_id, 0, Scope::Run)))?;
    assert!(matches!(client.recv()?, Message::Verdict(v) if v.id == other_id));
    Ok(())
}

#[test]
fn a_watcher_that_closes_its_side_gets_the_end_of_the_connection() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let _pentd = pentd(&rt, state.path(), &["daemon"])?;
    assert!(rt.wait_for_socket());
    let mut watcher = Client::connect(&rt)?;
    watcher.send(Message::Watch)?;
    watcher.write.shutdown(std::net::Shutdown::Write)?;
    // At once, not after the drain limit of the writer (5 s): the end of
    // the connection removes the watcher, so the writer ends.
    watcher
        .write
        .set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut line = String::new();
    let n = watcher.read.read_line(&mut line)?;
    assert_eq!(n, 0, "pentd must end the connection: {line}");
    Ok(())
}

#[test]
fn pentd_closes_a_watcher_that_does_not_read() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let _pentd = pentd(&rt, state.path(), &["daemon"])?;
    assert!(rt.wait_for_socket());
    let mut watcher = Client::connect(&rt)?;
    watcher.send(Message::Watch)?;
    // Far more questions than the buffers of the socket and the outbox
    // hold, in six runs, because one run has at most 1024 open
    // questions. The watcher reads nothing meanwhile.
    let mut sessions = Vec::new();
    for run in 0..6_u16 {
        let mut session = Client::session(&rt, "cargo")?;
        for port in 1..=1000_u16 {
            session.ask(port_ask(run * 1000 + port)?)?;
        }
        sessions.push(session);
    }
    let mut session = sessions.pop().ok_or("no session")?;
    // pentd closed the watcher: a read of all that waits ends with the
    // end of the connection, not with the time limit.
    let mut seen = 0_usize;
    let mut line = String::new();
    loop {
        line.clear();
        match watcher.read.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => seen += 1,
            Err(e) => return Err(format!("no end after {seen} lines: {e}").into()),
        }
    }
    assert!(seen < 6000, "pentd sent all {seen} lines");
    // The session still works.
    let id = session.ask(port_ask(6001)?)?;
    let mut client = Client::connect(&rt)?;
    client.send(Message::Answer(answer(id, 0, Scope::Run)))?;
    assert!(matches!(session.recv()?, Message::Verdict(v) if v.id == id));
    Ok(())
}

#[test]
fn a_watcher_that_answers_gets_one_verdict_and_a_second_watch_changes_nothing() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let _pentd = pentd(&rt, state.path(), &["daemon"])?;
    assert!(rt.wait_for_socket());
    let mut monitor = Client::connect(&rt)?;
    monitor.send(Message::Watch)?;
    monitor.send(Message::Watch)?;
    let mut session = Client::session(&rt, "cargo")?;
    let id = session.ask(port_ask(5432)?)?;
    // One copy of the question, then one copy of the verdict.
    assert!(matches!(monitor.recv()?, Message::Question(q) if q.id == id));
    monitor.send(Message::Answer(answer(id, 0, Scope::Run)))?;
    assert!(matches!(monitor.recv()?, Message::Verdict(v) if v.id == id));
    monitor
        .write
        .set_read_timeout(Some(Duration::from_millis(500)))?;
    match monitor.recv() {
        Err(_) => Ok(()),
        Ok(extra) => Err(format!("a second copy: {extra:?}").into()),
    }
}

#[test]
fn a_new_connection_keeps_pentd_alive_before_its_first_message() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let mut pentd = pentd(&rt, state.path(), &["daemon", "--spawned"])?;
    let mut client = loop {
        if let Ok(client) = Client::connect(&rt) {
            break client;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    // Silent for longer than the linger time.
    std::thread::sleep(Duration::from_millis(600));
    assert!(
        pentd.0.try_wait()?.is_none(),
        "pentd stopped under a live connection"
    );
    client.send(Message::Hold(Hold::Run {
        workspace: None,
        key: "cargo".parse()?,
        command: vec![],
        home: None,
    }))?;
    let id = client.ask(port_ask(80)?)?;
    let mut answerer = Client::connect(&rt)?;
    answerer.send(Message::Answer(answer(id, 0, Scope::Run)))?;
    assert!(matches!(client.recv()?, Message::Verdict(v) if v.id == id));
    Ok(())
}
