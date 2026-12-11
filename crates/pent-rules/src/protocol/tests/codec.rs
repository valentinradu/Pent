//! The tests of the line codec: the round trip, the stable form, the
//! version, the limits and the refusal of a bad value.

use super::*;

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

#[test]
fn each_message_survives_a_round_trip_on_one_line() -> Result<(), ProtocolError> {
    for message in all_messages() {
        let line = message.encode_line()?;
        assert!(line.ends_with('\n'), "{line}");
        assert_eq!(line.matches('\n').count(), 1, "{line}");
        assert!(line.starts_with("{\"v\":3,"), "{line}");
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
        "{\"v\":3,\"msg\":{\"answer\":{\"id\":\"222229\",\"decision\":\"allow\",\"width\":1,\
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
        "{\"v\":3,\"msg\":{\"hold\":{\"run\":{\"key\":\"cargo\",\"command\":[]}}}}\n"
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
    // An access with no deadline sends no field, and the line decodes to
    // the same ask.
    let patient = Message::Ask(Ask {
        deadline: None,
        ..ask()
    });
    let line = patient.encode_line()?;
    assert!(!line.contains("deadline"), "{line}");
    assert_eq!(Message::decode_line(&line)?, patient);
    Ok(())
}

#[test]
fn the_version_comes_before_the_frame_and_the_message() {
    // A newer pent can send a message that this pent does not know, a
    // new field in the frame, or no `msg`.
    for newer in [
        "{\"v\":4,\"msg\":{\"stream\":{\"x\":1}}}",
        "{\"v\":4,\"id\":5,\"msg\":{\"hold\":\"daemon\"}}",
        "{\"v\":4,\"body\":[1,2]}",
    ] {
        assert!(
            matches!(Message::decode_line(newer), Err(ProtocolError::Version(4))),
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
    // A pent of version 2 needs a deadline in `Ask` and knows no
    // recommendation in `Advice`: its line gives the version error too.
    assert!(
        matches!(
            Message::decode_line("{\"v\":2,\"msg\":{\"hold\":\"daemon\"}}"),
            Err(ProtocolError::Version(2))
        ),
        "a line of version 2"
    );
    for bad in [
        "{\"msg\":{\"hold\":\"daemon\"}}",
        "{\"v\":3,\"id\":5,\"msg\":{\"hold\":\"daemon\"}}",
        "{\"v\":3}",
        "[]",
        "[3]",
    ] {
        assert!(
            matches!(Message::decode_line(bad), Err(ProtocolError::Json(_))),
            "{bad}"
        );
    }
}

#[test]
fn a_line_with_a_bad_value_is_refused() {
    let line = |msg: &str| format!("{{\"v\":3,\"msg\":{msg}}}");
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
        |note: &str| format!(r#"{{"v":3,"msg":{{"advice":{{"id":"222223","note":"{note}"}}}}}}"#);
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
    let line = "{\"v\":3,\"msg\":{\"\\u001b]0;pwned\\u0007\":{}}}";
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
        "{{\"v\":3,\"msg\":{{\"hold\":{{\"run\":{{\"key\":\"x\",\"command\":[\"{}\"]}}}}}}}}",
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
