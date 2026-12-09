
use super::*;
use std::path::Path;

#[test]
fn json_round_trip() -> Result<(), serde_json::Error> {
    let events = vec![
        WatchEvent::Fs {
            op: FsOp::Create,
            path: PathBuf::from("/home/u/.claude/x.json"),
            process: ProcessInfo {
                pid: 7,
                name: "claude".to_string(),
            },
            outcome: Outcome::Allowed,
        },
        WatchEvent::Fs {
            op: FsOp::Read,
            path: PathBuf::from("/home/u/.ssh/id_ed25519"),
            process: ProcessInfo {
                pid: 9,
                name: "ssh".to_string(),
            },
            outcome: Outcome::Denied,
        },
        WatchEvent::Connect {
            host: "api.anthropic.com".to_string(),
            port: 443,
            protocol: NetProtocol::HttpConnect,
            outcome: Outcome::Allowed,
        },
        WatchEvent::LocalhostConnect {
            port: 5432,
            process: ProcessInfo {
                pid: 11,
                name: "psql".to_string(),
            },
            outcome: Outcome::Denied,
        },
    ];
    for e in events {
        let line = e.to_json_line()?;
        assert_eq!(WatchEvent::from_json_line(&line)?, e);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_path_that_is_not_utf8_round_trips() -> Result<(), serde_json::Error> {
    use std::os::unix::ffi::OsStringExt as _;
    let path = PathBuf::from(std::ffi::OsString::from_vec(b"/home/u/\xff\xfe/x".to_vec()));
    let event = WatchEvent::Fs {
        op: FsOp::Read,
        path,
        process: ProcessInfo {
            pid: 3,
            name: "tool".to_string(),
        },
        outcome: Outcome::Allowed,
    };
    let line = event.to_json_line()?;
    assert!(line.contains("\"bytes\""), "{line}");
    assert!(!line.contains('\n'), "{line}");
    assert_eq!(WatchEvent::from_json_line(&line)?, event);
    Ok(())
}

/// A path that is neither a string nor an object gets an error that
/// names the two forms, so the user can repair the log.
#[test]
fn the_error_for_a_path_of_another_type_names_the_two_forms() {
    let line = "{\"type\":\"fs\",\"op\":\"read\",\"path\":5,\
                    \"process\":{\"pid\":1,\"name\":\"p\"},\"outcome\":{\"kind\":\"allowed\"}}";
    let message = match WatchEvent::from_json_line(line) {
        Ok(event) => format!("a number must not parse as a path: {event:?}"),
        Err(error) => error.to_string(),
    };
    assert!(
        message.contains("a path as a string, or an object with the field \"bytes\""),
        "{message}"
    );
}

/// A log of an earlier version holds the path as a plain string.
#[test]
fn a_path_as_a_plain_string_still_reads() -> Result<(), serde_json::Error> {
    let line = "{\"type\":\"fs\",\"op\":\"read\",\"path\":\"/a/b\",\
                    \"process\":{\"pid\":1,\"name\":\"p\"},\"outcome\":{\"kind\":\"allowed\"}}";
    let event = WatchEvent::from_json_line(line)?;
    assert!(
        matches!(&event, WatchEvent::Fs { path, .. } if path == Path::new("/a/b")),
        "{event:?}"
    );
    Ok(())
}

// ========================================================================
// The lines that the coverage run found open.
// See docs/testing/fuzzing-and-coverage.md.
// ========================================================================

/// `outcome` answers for an event of each kind. The summary reads the
/// outcome of every event, so one arm that gives the wrong value would
/// put a denied access in the rules.
#[test]
fn the_outcome_of_each_kind_of_event() {
    let process = ProcessInfo {
        pid: 1,
        name: "p".to_string(),
    };
    let events = [
        WatchEvent::Fs {
            op: FsOp::Read,
            path: PathBuf::from("/a"),
            process: process.clone(),
            outcome: Outcome::Allowed,
        },
        WatchEvent::UnixConnect {
            target: "/run/x".to_string(),
            process: process.clone(),
            outcome: Outcome::Denied,
        },
        WatchEvent::Dns {
            name: "a.example".to_string(),
            qtype: "A".to_string(),
            outcome: Outcome::Allowed,
        },
        WatchEvent::Connect {
            host: "a.example".to_string(),
            port: 443,
            protocol: NetProtocol::Socks5,
            outcome: Outcome::Denied,
        },
        WatchEvent::LocalhostConnect {
            port: 5432,
            process,
            outcome: Outcome::Allowed,
        },
    ];
    let outcomes: Vec<Outcome> = events.iter().map(WatchEvent::outcome).collect();
    assert_eq!(
        outcomes,
        vec![
            Outcome::Allowed,
            Outcome::Denied,
            Outcome::Allowed,
            Outcome::Denied,
            Outcome::Allowed,
        ]
    );
}

/// A path that is neither a string nor an object gives an error that
/// names both forms. The user sees this message when a log line is
/// broken.
#[test]
fn a_path_of_another_type_names_both_forms() {
    let line = "{\"type\":\"fs\",\"op\":\"read\",\"path\":5,\
                    \"process\":{\"pid\":1,\"name\":\"p\"},\"outcome\":{\"kind\":\"allowed\"}}";
    let Err(error) = WatchEvent::from_json_line(line) else {
        panic!("a number is not a path");
    };
    let message = error.to_string();
    assert!(
        message.contains("a path as a string"),
        "the message must name the string form: {message}"
    );
    assert!(
        message.contains("bytes"),
        "the message must name the raw form: {message}"
    );
}

/// An object with no `bytes` field is not a path either.
#[test]
fn a_path_object_without_bytes_is_an_error() {
    let line = "{\"type\":\"fs\",\"op\":\"read\",\"path\":{\"other\":1},\
                    \"process\":{\"pid\":1,\"name\":\"p\"},\"outcome\":{\"kind\":\"allowed\"}}";
    let Err(error) = WatchEvent::from_json_line(line) else {
        panic!("an object with no bytes field is not a path");
    };
    assert!(
        error.to_string().contains("bytes"),
        "the message must name the field: {error}"
    );
}
