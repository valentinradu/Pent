//! The clients of the CLI through pentd: `pent questions`, `pent allow`,
//! `pent deny`, `pent denials` and `pent rules`.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Output, Stdio};
use std::time::{Duration, Instant};

use pent_rules::{
    DecidedBy, Decision, Event, FileKind, Message, PathWidth, Question, RejectReason, Request,
    RulePath, SessionId, Target, Timestamp,
};

use crate::common;
use crate::common::e2e::TestResult;
use crate::support::{pentd, Reap, Runtime};
use crate::wire::{port_ask, read_ask, Client};

mod forget;

/// Run `pent ARGS` with the runtime directory of `rt` and the state
/// directory `state`, and return its output.
fn pent(rt: &Runtime, state: &Path, args: &[&str]) -> std::io::Result<Output> {
    rt.pent(args)
        .env("XDG_STATE_HOME", state)
        .env("PENT_QUESTION_LIMIT_MS", "300")
        .env("HOME", state)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Return the output of a command that must succeed.
fn ok(output: &Output) -> Result<(String, String), common::e2e::BoxError> {
    let (out, err) = (text(&output.stdout), text(&output.stderr));
    if !output.status.success() {
        return Err(format!("{:?}\nstdout: {out}\nstderr: {err}", output.status).into());
    }
    Ok((out, err))
}

/// Return stderr of a command that must fail.
fn fails(output: &Output) -> Result<String, common::e2e::BoxError> {
    let err = text(&output.stderr);
    if output.status.success() {
        return Err(format!("the command succeeded: {err}").into());
    }
    Ok(err)
}

/// A pentd in the foreground, ready for connections.
fn ready(rt: &Runtime, state: &Path) -> Result<Reap, common::e2e::BoxError> {
    let pentd = pentd(rt, state, &["daemon"])?;
    if !rt.wait_for_socket() {
        return Err("pentd never listened".into());
    }
    Ok(pentd)
}

/// Two rules of the key `cargo`: a read and a port.
const TWO_RULES: &str = r#"version = 1

# The registry.
[[rule]]
kind = "read"
width = "subtree"
path = "/home/u/reg"
decision = "allow"
source = "human"
created = 2026-11-22T12:00:00Z

# The database.
[[rule]]
kind = "localhost"
port = 5432
decision = "deny"
source = "human"
created = 2026-11-22T12:00:01Z
"#;

#[test]
fn pent_questions_and_pent_allow_answer_with_a_width_and_a_rule() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let _pentd = ready(&rt, state.path())?;
    let mut session = Client::session(&rt, "cargo")?;
    let id = session.ask(read_ask("/home/u/reg/a", "/home/u/reg")?)?;

    let (out, _) = ok(&pent(&rt, state.path(), &["questions"])?)?;
    assert!(
        out.starts_with(&format!("{id}  cargo  read /home/u/reg/a\n")),
        "{out}"
    );
    assert!(
        out.contains("    --width 1  read /home/u/reg/**\n"),
        "{out}"
    );
    let (json, _) = ok(&pent(&rt, state.path(), &["questions", "--json"])?)?;
    let question: Question = serde_json::from_str(json.trim())?;
    assert_eq!(question.id, id);

    let number = id.to_string();
    let args = ["allow", number.as_str(), "--width", "1", "--remember"];
    let (_, err) = ok(&pent(&rt, state.path(), &args)?)?;
    assert!(
        err.contains("allow read /home/u/reg/** (remembered)"),
        "{err}"
    );
    match session.recv()? {
        Message::Verdict(v) => {
            assert_eq!(v.id, id);
            assert_eq!(v.decision, Decision::Allow);
            assert_eq!(
                v.target,
                Target::File {
                    kind: FileKind::Read,
                    width: PathWidth::Subtree(RulePath::new("/home/u/reg")?),
                }
            );
        }
        other => return Err(format!("{other:?}").into()),
    }

    let (out, _) = ok(&pent(&rt, state.path(), &["rules", "list"])?)?;
    assert_eq!(out, format!("{:<24} 1 rule\n", "cargo"));
    let (out, _) = ok(&pent(&rt, state.path(), &["rules", "show", "cargo"])?)?;
    assert!(
        out.starts_with("  1  allow  read /home/u/reg/**  human  "),
        "{out}"
    );
    let (_, err) = ok(&pent(&rt, state.path(), &["questions"])?)?;
    assert!(err.contains("none"), "{err}");
    Ok(())
}

#[test]
fn pent_deny_with_a_bad_width_fails_and_the_question_stays() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let _pentd = ready(&rt, state.path())?;
    let mut session = Client::session(&rt, "psql")?;
    let id = session.ask(port_ask(5432)?)?;
    let number = id.to_string();

    let err = fails(&pent(
        &rt,
        state.path(),
        &["deny", &number, "--width", "5"],
    )?)?;
    assert!(err.contains("the width is not in the menu"), "{err}");
    let err = fails(&pent(&rt, state.path(), &["allow", "zzzzzz"])?)?;
    assert!(err.contains("no open question has this code"), "{err}");
    // A number of the old form is not a code.
    let err = fails(&pent(&rt, state.path(), &["allow", "7"])?)?;
    assert!(err.contains("7 is not a code of pent"), "{err}");

    let (_, err) = ok(&pent(&rt, state.path(), &["deny", &number])?)?;
    assert!(err.contains("deny localhost 5432 (this run)"), "{err}");
    assert!(
        matches!(session.recv()?, Message::Verdict(v) if v.id == id && v.decision == Decision::Deny)
    );
    // The scope `run` writes no rule.
    assert!(!state.path().join("pent/rules/psql.toml").exists());
    Ok(())
}

fn event(time: i64, request: Request, decided_by: DecidedBy) -> Message {
    Message::Event(Event {
        // A false number: pentd puts the number of the session.
        session: SessionId(42),
        time: Timestamp(time),
        program: "node".into(),
        request,
        decided_by,
    })
}

#[test]
fn pent_denials_shows_the_refusals_of_each_session() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let _pentd = ready(&rt, state.path())?;
    let domain = |name: &str| -> Result<Request, common::e2e::BoxError> {
        Ok(Request::Domain(name.parse()?))
    };
    let mut first = Client::session(&rt, "npm")?;
    first.send(event(
        1,
        domain("evil.example")?,
        DecidedBy::Rule(Decision::Deny),
    ))?;
    first.send(event(
        2,
        domain("ok.example")?,
        DecidedBy::Rule(Decision::Allow),
    ))?;
    // An ask after the events: pentd has the events when it numbers it.
    let first_q = first.ask(port_ask(1)?)?;
    let mut second = Client::session(&rt, "cargo")?;
    second.send(event(3, domain("x.example")?, DecidedBy::Hidden))?;
    second.ask(port_ask(2)?)?;
    let first_session = {
        let mut c = Client::connect(&rt)?;
        c.send(Message::Questions)?;
        match c.recv()? {
            Message::Question(q) if q.id == first_q => q.ask.session,
            other => return Err(format!("{other:?}").into()),
        }
    };

    let (out, _) = ok(&pent(&rt, state.path(), &["denials"])?)?;
    assert!(out.contains("  npm\n"), "{out}");
    assert!(
        out.contains("domain evil.example  by node  (a rule)"),
        "{out}"
    );
    assert!(
        !out.contains("ok.example"),
        "an allow is not a refusal: {out}"
    );
    assert!(out.contains("  cargo\n"), "{out}");
    assert!(
        out.contains("domain x.example  by node  (a file of pent (ENOENT))"),
        "{out}"
    );

    let number = first_session.to_string();
    let (out, _) = ok(&pent(&rt, state.path(), &["denials", &number])?)?;
    assert!(
        out.starts_with(&format!("session {number}  npm\n")),
        "{out}"
    );
    assert!(!out.contains("x.example"), "{out}");

    let err = fails(&pent(&rt, state.path(), &["denials", "zzzzzz"])?)?;
    assert!(err.contains("knows no session"), "{err}");
    Ok(())
}

#[test]
fn only_a_session_sends_events_and_a_session_cannot_read_or_forget() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let _pentd = ready(&rt, state.path())?;
    let rejected =
        |client: &mut Client, message: Message| -> Result<RejectReason, common::e2e::BoxError> {
            client.send(message)?;
            match client.recv()? {
                Message::Rejected(r) => Ok(r.reason),
                other => Err(format!("pentd sent {other:?}").into()),
            }
        };
    let mut client = Client::connect(&rt)?;
    let fake = event(
        1,
        Request::Localhost(std::num::NonZeroU16::MIN),
        DecidedBy::Hidden,
    );
    assert_eq!(rejected(&mut client, fake)?, RejectReason::NotPermitted);

    let mut session = Client::session(&rt, "cargo")?;
    let forget = Message::Forget(pent_rules::Forget {
        key: "cargo".parse()?,
        target: None,
        workspace: None,
    });
    for message in [Message::Questions, Message::Denials(None), forget] {
        assert_eq!(rejected(&mut session, message)?, RejectReason::NotPermitted);
    }
    // The client event left no refusal.
    let (_, err) = ok(&pent(&rt, state.path(), &["denials"])?)?;
    assert!(err.contains("none"), "{err}");
    Ok(())
}

#[test]
fn a_list_longer_than_the_outbox_reaches_the_client_whole() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let _pentd = ready(&rt, state.path())?;
    // 600 open questions: more than the 256 items of an outbox.
    let mut sessions = Vec::new();
    for run in 0..2_u16 {
        let mut session = Client::session(&rt, "cargo")?;
        for port in 1..=300_u16 {
            session.ask(port_ask(run * 1000 + port)?)?;
        }
        sessions.push(session);
    }
    let (out, _) = ok(&pent(&rt, state.path(), &["questions", "--json"])?)?;
    assert_eq!(out.lines().count(), 600);
    // A watcher gets each open question too.
    let mut watcher = Client::connect(&rt)?;
    watcher.send(Message::Watch)?;
    for i in 0..600 {
        if !matches!(watcher.recv()?, Message::Question(_)) {
            return Err(format!("message {i} is not a question").into());
        }
    }
    Ok(())
}

#[test]
fn a_wide_answer_for_more_questions_than_the_outbox_reaches_each_one() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let _pentd = ready(&rt, state.path())?;
    let mut session = Client::session(&rt, "cargo")?;
    let mut first = None;
    for i in 0..300 {
        let id = session.ask(read_ask(&format!("/home/u/reg/f{i}"), "/home/u/reg")?)?;
        first.get_or_insert(id);
    }
    let first = first.ok_or("no question")?;
    let number = first.to_string();
    let (_, err) = ok(&pent(
        &rt,
        state.path(),
        &["allow", &number, "--width", "1"],
    )?)?;
    assert!(err.contains("allow read /home/u/reg/**"), "{err}");
    for i in 0..300 {
        if !matches!(session.recv()?, Message::Verdict(_)) {
            return Err(format!("message {i} is not a verdict").into());
        }
    }
    Ok(())
}

#[test]
fn pentd_computes_the_class_and_the_menu_and_ignores_those_of_the_session() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let _pentd = ready(&rt, state.path())?;
    // pentd has `HOME` = `state`. A faulty session calls a key in it
    // normal and offers the subtree of `.ssh`.
    let home = state.path().display().to_string();
    let mut session = Client::session(&rt, "cargo")?;
    let mut ask = read_ask(&format!("{home}/.ssh/id_ed25519"), &format!("{home}/.ssh"))?;
    ask.class = pent_rules::Class::Normal;
    session.send(Message::Ask(ask))?;
    let question = match session.recv()? {
        Message::Question(q) => q,
        other => return Err(format!("{other:?}").into()),
    };
    assert!(
        matches!(question.ask.class, pent_rules::Class::Sensitive(_)),
        "{:?}",
        question.ask.class
    );
    assert_eq!(question.ask.menu.len(), 1, "{:?}", question.ask.menu);
    let number = question.id.to_string();
    let err = fails(&pent(
        &rt,
        state.path(),
        &["allow", &number, "--width", "1"],
    )?)?;
    assert!(err.contains("the width is not in the menu"), "{err}");

    // An access in the pent class gets no question.
    let rules = format!("{home}/pent/rules/cargo.toml");
    session.send(Message::Ask(read_ask(
        &rules,
        &format!("{home}/pent/rules"),
    )?))?;
    match session.recv()? {
        Message::Rejected(r) => assert_eq!(r.reason, RejectReason::NoAnswer),
        other => return Err(format!("{other:?}").into()),
    }
    Ok(())
}

#[test]
fn a_client_stops_when_pentd_does_not_reply() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    // A listener that never accepts: the connection and the request go
    // into the queue of the kernel, and no reply comes.
    std::fs::create_dir_all(rt.pent_dir())?;
    std::fs::set_permissions(rt.pent_dir(), std::fs::Permissions::from_mode(0o700))?;
    let _silent = std::os::unix::net::UnixListener::bind(rt.socket())?;
    let start = Instant::now();
    let output = rt
        .pent(&["questions"])
        .env("XDG_STATE_HOME", state.path())
        .env("PENT_QUESTION_LIMIT_MS", "300")
        .env("HOME", state.path())
        .env("PENT_REPLY_WAIT_MS", "200")
        .stderr(Stdio::piped())
        .output()?;
    let err = fails(&output)?;
    assert!(err.contains("pentd sent no reply in time"), "{err}");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    Ok(())
}

#[test]
fn each_client_fails_when_no_pentd_runs_and_starts_none() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    std::fs::create_dir_all(state.path().join("pent/rules"))?;
    std::fs::write(state.path().join("pent/rules/cargo.toml"), TWO_RULES)?;
    for args in [
        &["allow", "222223"][..],
        &["deny", "222223"],
        &["questions"],
        &["denials"],
        &["rules", "forget", "cargo"],
    ] {
        let err = fails(&pent(&rt, state.path(), args)?)?;
        assert!(err.contains("pentd does not run"), "{args:?}: {err}");
    }
    assert!(!rt.socket().exists(), "a client started pentd");
    // `list` and `show` read the files and need no pentd.
    let (out, _) = ok(&pent(&rt, state.path(), &["rules", "list"])?)?;
    assert!(out.contains("2 rules"), "{out}");
    Ok(())
}
