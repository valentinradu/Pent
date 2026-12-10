//! The tests of the values of the protocol: the times, the deadlines, the
//! deciders, the codes and the requests.

use super::*;
use crate::protocol::code::{CODE_ALPHABET, CODE_LEN};
use std::time::SystemTime;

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
