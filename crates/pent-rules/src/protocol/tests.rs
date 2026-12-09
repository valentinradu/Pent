
use super::*;
use crate::class::Sensitive;
use crate::rule::{DomainWidth, PathWidth};

fn path(p: &str) -> RulePath {
    RulePath::new(p).unwrap_or_else(|e| panic!("{e}"))
}

fn deadline(secs: u64) -> Deadline {
    Deadline::new(Duration::from_secs(secs)).unwrap_or_else(|e| panic!("{e}"))
}

fn ask() -> Ask {
    let p = path("/home/u/.cargo/registry/x");
    Ask {
        session: SessionId(3),
        key: "claude".parse().unwrap_or_else(|e| panic!("{e}")),
        program: "/usr/bin/cargo \u{1b}[31m".to_string(),
        context: Context::default(),
        request: Request::File {
            kind: FileKind::Read,
            path: p.clone(),
        },
        class: Class::Normal,
        menu: vec![
            Target::File {
                kind: FileKind::Read,
                width: PathWidth::Exact(p),
            },
            Target::File {
                kind: FileKind::Read,
                width: PathWidth::Subtree(path("/home/u/.cargo/registry")),
            },
        ],
        asked: Timestamp(1_795_348_800_123),
        deadline: deadline(120),
    }
}

fn event(time: i64, request: Request, decided_by: DecidedBy) -> Message {
    Message::Event(Event {
        session: SessionId(3),
        time: Timestamp(time),
        program: "node".into(),
        request,
        decided_by,
    })
}

/// An ask that fits on one line only without its context: a long path
/// of control characters (six bytes each in JSON) in the request and in
/// the menu, and a full context of the same characters.
fn too_long_with_context() -> Ask {
    let part = "\u{1}".repeat(255);
    let p = path(&format!("/{}", vec![part.as_str(); 15].join("/")));
    let word = "\u{1}".repeat(crate::context::MAX_TEXT_LEN);
    Ask {
        context: Context::new(
            vec![crate::context::ProcessFacts {
                name: "cargo".into(),
                exe: None,
                command: vec![word.clone(); crate::context::MAX_ARGS],
            }],
            Some(word),
            Vec::new(),
        ),
        request: Request::File {
            kind: FileKind::Read,
            path: p.clone(),
        },
        menu: vec![Target::File {
            kind: FileKind::Read,
            width: PathWidth::Exact(p),
        }],
        ..ask()
    }
}

#[test]
fn a_message_too_long_with_its_context_loses_only_the_context() {
    let long = too_long_with_context();
    for mut message in [
        Message::Ask(long.clone()),
        Message::Question(Question {
            id: QuestionId(CODE_SPACE - 1),
            ask: long.clone(),
        }),
    ] {
        assert!(message.encode_line().is_err());
        let Ok((line, true)) = message.encode_line_shedding_context() else {
            panic!("the context must go");
        };
        assert!(Message::decode_line(&line).is_ok());
        let ask = match &message {
            Message::Ask(ask) | Message::Question(Question { ask, .. }) => ask,
            _ => panic!("another message"),
        };
        assert!(ask.context.is_empty());
        assert_eq!(ask.request, long.request);
    }
    // A message that fits keeps its context.
    let mut short = Message::Ask(Ask {
        context: Context::new(Vec::new(), Some("/w".into()), Vec::new()),
        ..ask()
    });
    let Ok((_, false)) = short.encode_line_shedding_context() else {
        panic!("the context must stay");
    };
    assert!(matches!(short, Message::Ask(a) if !a.context.is_empty()));
}

fn domain_request(name: &DomainName) -> Request {
    Request::Domain(name.clone())
}

fn all_messages() -> Vec<Message> {
    let name: DomainName = "api.example.com".parse().unwrap_or_else(|e| panic!("{e}"));
    let port = NonZeroU16::new(5432).unwrap_or(NonZeroU16::MIN);
    let mut sensitive = ask();
    sensitive.class = Class::Sensitive(Sensitive::Credential);
    sensitive.request = Request::UnixSocket(path("/run/docker.sock"));
    sensitive.menu = vec![
        Target::UnixSocket(path("/run/docker.sock")),
        Target::Domain(
            DomainWidth::wildcard(name.clone(), crate::rule::Depth::Any)
                .unwrap_or_else(|e| panic!("{e}")),
        ),
        Target::Localhost(port),
    ];
    // A question with each fact of a context, and a control character
    // in its text.
    sensitive.context = Context::new(
        vec![crate::context::ProcessFacts {
            name: "dockerd\u{1b}".into(),
            exe: Some("/usr/bin/python3".into()),
            command: vec!["python3".into(), "train.py".into()],
        }],
        Some("/home/u/ml".into()),
        vec![crate::context::Earlier {
            request: domain_request(&name),
            decision: Decision::Deny,
        }],
    );
    let domain =
        |s: &str| -> Request { Request::Domain(s.parse().unwrap_or_else(|e| panic!("{e}"))) };
    vec![
        Message::Hold(Hold::Run {
            workspace: None,
            key: "cargo".parse().unwrap_or_else(|e| panic!("{e}")),
            command: vec!["cargo".into(), "build".into(), "\n".into()],
            home: Some(RulePath::new("/srv/alt").unwrap_or_else(|e| panic!("{e}"))),
        }),
        Message::Ask(ask()),
        Message::Question(Question {
            id: QuestionId(0),
            ask: sensitive,
        }),
        Message::Answer(Answer {
            id: QuestionId(7),
            decision: Decision::Allow,
            width: MenuIndex(1),
            scope: Scope::Remember,
            source: Source::Human,
        }),
        event(
            5,
            Request::Domain(name),
            DecidedBy::Answer {
                question: QuestionId(7),
                decision: Decision::Deny,
            },
        ),
        event(
            -6,
            Request::Localhost(port),
            DecidedBy::Deadline {
                question: QuestionId(8),
            },
        ),
        event(
            7,
            Request::File {
                kind: FileKind::Write,
                path: path("/home/u/.config/pent/pent.toml"),
            },
            DecidedBy::Hidden,
        ),
        event(8, domain("x.org"), DecidedBy::Rule(Decision::Allow)),
        event(9, domain("y.org"), DecidedBy::Flag(Decision::Allow)),
        event(10, domain("z.org"), DecidedBy::Base(Decision::Deny)),
        Message::Verdict(Verdict {
            id: QuestionId(7),
            decision: Decision::Allow,
            target: Target::Localhost(port),
            scope: Scope::Run,
            source: Source::Human,
        }),
        Message::Watch,
        Message::Rejected(Rejected {
            id: Some(QuestionId(9)),
            reason: RejectReason::BadWidth,
        }),
        Message::Rejected(Rejected {
            id: None,
            reason: RejectReason::NotPermitted,
        }),
        Message::Rejected(Rejected {
            id: None,
            reason: RejectReason::UnknownSession,
        }),
        Message::Rejected(Rejected {
            id: None,
            reason: RejectReason::NoAnswer,
        }),
        Message::Questions,
        Message::Denials(None),
        Message::Denials(Some(SessionId(4))),
        Message::Denial(Denial {
            key: "cargo".parse().unwrap_or_else(|e| panic!("{e}")),
            event: Event {
                session: SessionId(4),
                time: Timestamp(10),
                program: "rustc".into(),
                request: domain("z.org"),
                decided_by: DecidedBy::Rule(Decision::Deny),
            },
        }),
        Message::Forget(Forget {
            key: "cargo".parse().unwrap_or_else(|e| panic!("{e}")),
            target: Some(Target::Localhost(port)),
            workspace: None,
        }),
        Message::Forget(Forget {
            key: "cargo".parse().unwrap_or_else(|e| panic!("{e}")),
            target: Some(Target::Localhost(port)),
            workspace: Some(path("/srv/app")),
        }),
        Message::Forget(Forget {
            key: "cargo".parse().unwrap_or_else(|e| panic!("{e}")),
            target: None,
            workspace: None,
        }),
        Message::Forgotten(Forgotten {
            key: "cargo".parse().unwrap_or_else(|e| panic!("{e}")),
            count: 2,
        }),
        Message::Session(SessionInfo {
            workspace: None,
            id: SessionId(4),
            key: "cargo".parse().unwrap_or_else(|e| panic!("{e}")),
            command: vec!["cargo".into(), "\u{1b}[2J".into()],
            live: true,
        }),
        Message::EventsDropped(EventsDropped { count: 12 }),
        Message::Gone(QuestionId(3)),
        Message::End,
    ]
}

#[test]
fn each_message_survives_a_round_trip_on_one_line() -> Result<(), ProtocolError> {
    for message in all_messages() {
        let line = message.encode_line()?;
        assert!(line.ends_with('\n'), "{line}");
        assert_eq!(line.matches('\n').count(), 1, "{line}");
        assert!(line.starts_with("{\"v\":2,"), "{line}");
        assert_eq!(Message::decode_line(&line)?, message);
        assert_eq!(Message::decode_line(line.trim_end())?, message);
    }
    Ok(())
}

#[test]
fn the_form_of_a_line_is_stable() -> Result<(), ProtocolError> {
    let answer = Message::Answer(Answer {
        id: QuestionId(7),
        decision: Decision::Allow,
        width: MenuIndex(1),
        scope: Scope::Remember,
        source: Source::Human,
    });
    assert_eq!(
        answer.encode_line()?,
        "{\"v\":2,\"msg\":{\"answer\":{\"id\":\"222229\",\"decision\":\"allow\",\"width\":1,\
             \"scope\":\"remember\",\"source\":\"human\"}}}\n"
    );
    let hold = Message::Hold(Hold::Run {
        workspace: None,
        key: "cargo".parse().unwrap_or_else(|e| panic!("{e}")),
        command: vec![],
        home: None,
    });
    assert_eq!(
        hold.encode_line()?,
        "{\"v\":2,\"msg\":{\"hold\":{\"run\":{\"key\":\"cargo\",\"command\":[]}}}}\n"
    );
    // A line of a run that knows no home decodes with no home.
    let decoded = Message::decode_line(&hold.encode_line()?)?;
    assert!(matches!(
        decoded,
        Message::Hold(Hold::Run { home: None, .. })
    ));
    let line = Message::Ask(ask()).encode_line()?;
    assert!(line.contains("\"asked\":1795348800123,"), "{line}");
    assert!(line.contains("\"deadline\":120000}"), "{line}");
    Ok(())
}

#[test]
fn the_version_comes_before_the_frame_and_the_message() {
    // A newer pent can send a message that this pent does not know, a
    // new field in the frame, or no `msg`.
    for newer in [
        "{\"v\":3,\"msg\":{\"stream\":{\"x\":1}}}",
        "{\"v\":3,\"id\":5,\"msg\":{\"hold\":\"daemon\"}}",
        "{\"v\":3,\"body\":[1,2]}",
    ] {
        assert!(
            matches!(Message::decode_line(newer), Err(ProtocolError::Version(3))),
            "{newer}"
        );
    }
    // A pent of version 1 knows other fields (phases 8 and 9 added
    // fields to `Hold`, `Ask`, `SessionInfo` and `Forget`): its line
    // gives the version error, not a JSON error.
    assert!(
        matches!(
            Message::decode_line("{\"v\":1,\"msg\":{\"hold\":\"daemon\"}}"),
            Err(ProtocolError::Version(1))
        ),
        "a line of version 1"
    );
    for bad in [
        "{\"msg\":{\"hold\":\"daemon\"}}",
        "{\"v\":2,\"id\":5,\"msg\":{\"hold\":\"daemon\"}}",
        "{\"v\":2}",
        "[]",
        "[2]",
    ] {
        assert!(
            matches!(Message::decode_line(bad), Err(ProtocolError::Json(_))),
            "{bad}"
        );
    }
}

#[test]
fn a_line_with_a_bad_value_is_refused() {
    let line = |msg: &str| format!("{{\"v\":2,\"msg\":{msg}}}");
    let event = |request: &str| {
        line(&format!(
            r#"{{"event":{{"session":"222223","time":0,"program":"x","request":{request},"decided_by":"hidden"}}}}"#
        ))
    };
    let mut bad = vec![
        // A relative path, a `..` component and a NUL byte.
        event(r#"{"unix_socket":"run/x"}"#),
        event(r#"{"unix_socket":"/run/../x"}"#),
        event(r#"{"unix_socket":"/run/x\u0000y"}"#),
        // Port 0.
        event(r#"{"localhost":0}"#),
        // A key that is not a safe file name.
        line(r#"{"hold":{"run":{"key":"../x","command":[]}}}"#),
        line(r#"{"hold":{"run":{"key":".hidden","command":[]}}}"#),
        // An unknown field, an unknown message, an unknown value.
        line(
            r#"{"answer":{"id":"222223","decision":"allow","width":0,"scope":"run","source":"human","extra":1}}"#,
        ),
        line(r#"{"grant":{"id":1}}"#),
        line(
            r#"{"answer":{"id":"222223","decision":"maybe","width":0,"scope":"run","source":"human"}}"#,
        ),
        // A number, and a code with a character that it does not use.
        line(r#"{"denials":7}"#),
        line(r#"{"denials":"22222o"}"#),
    ];
    // The positive controls: with good values, the same forms decode.
    assert!(Message::decode_line(&event(r#"{"unix_socket":"/run/x"}"#)).is_ok());
    assert!(Message::decode_line(&line(r#"{"denials":"22222z"}"#)).is_ok());
    // A menu entry with a wildcard at a public suffix, with an unknown
    // field, and a deadline above the limit.
    let Ok(text) = Message::Ask(Ask {
        menu: Vec::new(),
        ..ask()
    })
    .encode_line() else {
        panic!("encode");
    };
    for menu in [
        r#"[{"domain":"*.co.uk"}]"#,
        r#"[{"file":{"kind":"read","width":{"exact":"/x"},"recursive":true}}]"#,
    ] {
        bad.push(text.replace("\"menu\":[]", &format!("\"menu\":{menu}")));
    }
    bad.push(text.replace("\"deadline\":120000", "\"deadline\":18446744073709551615"));
    bad.push(text.replace("\"deadline\":120000", "\"deadline\":600001"));
    // A context with a text over its limit; the same context with a short
    // text decodes.
    let short = text.replace("\"request\":", "\"context\":{\"cwd\":\"/w\"},\"request\":");
    assert!(Message::decode_line(&short).is_ok(), "{short}");
    bad.push(text.replace(
        "\"request\":",
        &format!(
            "\"context\":{{\"cwd\":\"{}\"}},\"request\":",
            "x".repeat(crate::context::MAX_TEXT_LEN + 1)
        ),
    ));
    for line in &bad {
        assert!(
            matches!(Message::decode_line(line), Err(ProtocolError::Json(_))),
            "{line}"
        );
    }
    // The limit itself is valid.
    let at_limit = text.replace("\"deadline\":120000", "\"deadline\":600000");
    assert!(Message::decode_line(&at_limit).is_ok(), "{at_limit}");
}

/// The note of the advisor has its own limit, also on the wire. Its
/// wire form is a JSON string.
#[test]
fn a_note_of_the_advisor_has_its_own_limit() -> Result<(), ProtocolError> {
    let line =
        |note: &str| format!(r#"{{"v":2,"msg":{{"advice":{{"id":"222223","note":"{note}"}}}}}}"#);
    let at_limit = "x".repeat(MAX_NOTE_LEN);
    let decoded = Message::decode_line(&line(&at_limit))?;
    let Message::Advice(advice) = &decoded else {
        panic!("not an advice: {decoded:?}");
    };
    assert_eq!(advice.note.as_str(), at_limit);
    assert_eq!(decoded.encode_line()?, format!("{}\n", line(&at_limit)));
    // A note over the limit is refused, also when an agent reason of
    // the same length is valid.
    let over = "x".repeat(MAX_NOTE_LEN + 1);
    assert!(over.len() <= MAX_REASON_LEN);
    for bad in [String::new(), over.clone()] {
        assert!(
            matches!(
                Message::decode_line(&line(&bad)),
                Err(ProtocolError::Json(_))
            ),
            "{bad}"
        );
    }
    assert_eq!(AdvisorNote::try_from(over), Err(BadNote(MAX_NOTE_LEN + 1)));
    assert_eq!(AdvisorNote::try_from(String::new()), Err(BadNote(0)));
    Ok(())
}

#[test]
fn the_text_of_an_error_escapes_control_characters() {
    let line = "{\"v\":2,\"msg\":{\"\\u001b]0;pwned\\u0007\":{}}}";
    let Err(e) = Message::decode_line(line) else {
        panic!("the line must be refused");
    };
    let text = e.to_string();
    assert!(!text.chars().any(char::is_control), "{text:?}");
    assert!(text.contains("\\u{1b}]0;pwned\\u{7}"), "{text}");
}

#[test]
fn a_long_line_or_an_inner_newline_is_refused() -> Result<(), ProtocolError> {
    let long = format!(
        "{{\"v\":2,\"msg\":{{\"hold\":{{\"run\":{{\"key\":\"x\",\"command\":[\"{}\"]}}}}}}}}",
        "a".repeat(MAX_LINE_LEN)
    );
    assert!(matches!(
        Message::decode_line(&long),
        Err(ProtocolError::TooLong(_))
    ));
    let mut big = ask();
    big.program = "a".repeat(MAX_LINE_LEN);
    assert!(matches!(
        Message::Ask(big).encode_line(),
        Err(ProtocolError::TooLong(_))
    ));
    let line = Message::Watch.encode_line()?;
    let two = format!("{line}{line}");
    assert!(matches!(
        Message::decode_line(&two),
        Err(ProtocolError::EmbeddedNewline)
    ));
    // The encoder escapes a newline inside a string, so the message
    // stays on one line.
    let mut odd = ask();
    odd.program = "a\nb\r\n".into();
    let line = Message::Ask(odd.clone()).encode_line()?;
    assert_eq!(line.matches('\n').count(), 1);
    assert_eq!(Message::decode_line(&line)?, Message::Ask(odd));
    Ok(())
}

#[test]
fn a_time_before_1970_is_negative_and_survives() {
    let before = SystemTime::UNIX_EPOCH - Duration::from_millis(1500);
    let t = Timestamp::from_system_time(before);
    assert_eq!(t, Timestamp(-1500));
    assert_eq!(t.to_system_time(), Some(before));
    let after = SystemTime::UNIX_EPOCH + Duration::new(5, 999_999);
    assert_eq!(Timestamp::from_system_time(after), Timestamp(5000));
    assert!(Timestamp::now().0 > 0);
}

#[test]
fn a_deadline_has_a_limit() {
    assert_eq!(deadline(120).duration(), Duration::from_secs(120));
    assert_eq!(
        Deadline::new(MAX_DEADLINE).map(Deadline::duration),
        Ok(MAX_DEADLINE)
    );
    assert!(Deadline::new(MAX_DEADLINE + Duration::from_millis(1)).is_err());
    assert!(Deadline::new(Duration::MAX).is_err());
}

#[test]
fn only_a_deny_a_deadline_and_a_hidden_file_are_refusals() {
    let question = QuestionId(1);
    for (decided_by, refusal) in [
        (DecidedBy::Flag(Decision::Allow), false),
        (DecidedBy::Flag(Decision::Deny), true),
        (DecidedBy::Rule(Decision::Allow), false),
        (DecidedBy::Rule(Decision::Deny), true),
        (
            DecidedBy::Answer {
                question,
                decision: Decision::Allow,
            },
            false,
        ),
        (
            DecidedBy::Answer {
                question,
                decision: Decision::Deny,
            },
            true,
        ),
        (DecidedBy::Deadline { question }, true),
        (DecidedBy::Hidden, true),
    ] {
        assert_eq!(decided_by.is_refusal(), refusal, "{decided_by:?}");
        let decision = if refusal {
            Decision::Deny
        } else {
            Decision::Allow
        };
        assert_eq!(decided_by.decision(), decision, "{decided_by:?}");
    }
}

#[test]
fn a_code_has_six_characters_and_survives_a_round_trip() {
    for value in [0, 1, 30, 31, 123_456_789, CODE_SPACE - 1] {
        let id = QuestionId(value);
        let text = id.to_string();
        assert_eq!(text.len(), CODE_LEN, "{text}");
        assert!(text.bytes().all(|b| CODE_ALPHABET.contains(&b)), "{text}");
        assert_eq!(text.parse::<QuestionId>(), Ok(id));
        assert_eq!(
            text.to_uppercase().parse::<SessionId>(),
            Ok(SessionId(value))
        );
    }
    assert_eq!(QuestionId(0).to_string(), "222222");
    assert_eq!(SessionId(CODE_SPACE - 1).to_string(), "zzzzzz");
    for bad in [
        "", "22222", "2222222", "22222o", "22222l", "2222 2", "22222é",
    ] {
        assert!(bad.parse::<QuestionId>().is_err(), "{bad}");
    }
    // A number out of the range has no JSON form.
    let answer = Message::Answer(Answer {
        id: QuestionId(CODE_SPACE),
        decision: Decision::Allow,
        width: MenuIndex(0),
        scope: Scope::Run,
        source: Source::Human,
    });
    assert!(answer.encode_line().is_err());
}

#[test]
fn a_request_has_a_short_text() {
    let name: DomainName = "a.example".parse().unwrap_or_else(|e| panic!("{e}"));
    let port = NonZeroU16::new(5432).unwrap_or(NonZeroU16::MIN);
    for (request, text) in [
        (ask().request, "read /home/u/.cargo/registry/x"),
        (Request::Domain(name), "domain a.example"),
        (Request::UnixSocket(path("/run/a")), "unix-socket /run/a"),
        (Request::Localhost(port), "localhost 5432"),
    ] {
        assert_eq!(request.to_string(), text);
    }
}

#[test]
fn a_request_and_an_access_map_both_ways() {
    let port = NonZeroU16::MIN;
    let name: DomainName = "a.example".parse().unwrap_or_else(|e| panic!("{e}"));
    let requests = [
        ask().request,
        Request::Domain(name),
        Request::UnixSocket(path("/run/a")),
        Request::Localhost(port),
    ];
    for request in requests {
        assert_eq!(Request::from(request.as_access()), request);
    }
}
