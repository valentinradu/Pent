//! The tests of the events of the static layers and of their causes.

use super::*;

/// A connection to a loopback address or a name below `localhost` is a
/// request of a port, as the proxy sees it; another address names no
/// rule.
#[test]
fn a_loopback_connection_is_a_port_request() {
    let key: RuleKey = "cargo".parse().unwrap();
    let connect = |host: &str| pent_rules::WatchEvent::Connect {
        host: host.to_string(),
        port: 5432,
        protocol: pent_rules::NetProtocol::Socks5,
        outcome: pent_rules::Outcome::Allowed,
    };
    let port = Request::Localhost(std::num::NonZeroU16::new(5432).unwrap());
    for host in [
        "localhost",
        "db.localhost",
        "LOCALHOST.",
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
    ] {
        assert_eq!(
            request_of(&connect(host), &key).map(|r| r.1),
            Some(port.clone()),
            "{host}"
        );
    }
    assert!(request_of(&connect("10.0.0.1"), &key).is_none());
    assert_eq!(
        request_of(&connect("crates.io"), &key).map(|r| r.1),
        Some(Request::Domain("crates.io".parse().unwrap()))
    );
}

/// A hook decision that waits longer than its life has no event any
/// more, so a later event does not take its cause.
#[test]
fn an_old_hook_decision_names_no_later_event() {
    let chain = Decider::new(set(vec![]), set(vec![]), classes(), None);
    let deadline = DecidedBy::Deadline {
        question: QuestionId(4),
    };
    let old = std::time::Instant::now()
        .checked_sub(HOOKED_LIFE + Duration::from_secs(1))
        .unwrap();
    chain.hooked.lock().unwrap().push_back(Hooked {
        request: domain("b.example"),
        decided_by: deadline,
        at: old,
    });
    assert_eq!(
        chain.take_hooked(&domain("b.example"), Decision::Deny),
        None
    );
    assert!(chain.hooked.lock().unwrap().is_empty());
    chain.hooked.lock().unwrap().push_back(Hooked {
        request: domain("b.example"),
        decided_by: deadline,
        at: std::time::Instant::now(),
    });
    assert_eq!(
        chain.take_hooked(&domain("b.example"), Decision::Deny),
        Some(deadline)
    );
}

#[tokio::test]
async fn a_static_event_names_its_cause() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let (mut seen, _task) = fake_pentd(theirs, None);
    let session = Session::over_stream(ours);
    let rules = set(vec![
        rule(Target::Domain("bad.org".parse().unwrap()), Decision::Deny),
        rule(Target::Domain("good.org".parse().unwrap()), Decision::Allow),
    ]);
    let chain = Decider::new(set(vec![]), rules, classes(), Some(session));
    let dns = |name: &str, outcome| WatchEvent::Dns {
        name: name.to_string(),
        qtype: "A".to_string(),
        outcome,
    };
    let connect = |host: &str, outcome| WatchEvent::Connect {
        host: host.to_string(),
        port: 5432,
        protocol: NetProtocol::Socks5,
        outcome,
    };
    let process = ProcessInfo {
        pid: 3,
        name: "cat".to_string(),
    };
    for event in [
        dns("bad.org", Outcome::Denied),
        dns("good.org", Outcome::Allowed),
        dns("new.org", Outcome::Denied),
        // The rule allows it, but a static layer refused it.
        dns("good.org", Outcome::Denied),
        // An address is not a request: no event.
        connect("10.0.0.1", Outcome::Denied),
        connect("127.0.0.1", Outcome::Denied),
        WatchEvent::Fs {
            op: FsOp::Create,
            path: PathBuf::from("/srv/out"),
            process: process.clone(),
            outcome: Outcome::Denied,
        },
        // An abstract socket is not a request: no event.
        WatchEvent::UnixConnect {
            target: "@bus".to_string(),
            process,
            outcome: Outcome::Denied,
        },
    ] {
        chain.report_watch(&event);
    }
    chain.flush().await;
    drop(chain);
    let mut got = Vec::new();
    while let Some(message) = seen.recv().await {
        if let Message::Event(e) = message {
            got.push((e.program, e.request, e.decided_by));
        }
    }
    let port = NonZeroU16::new(5432).unwrap();
    let deny = DecidedBy::Base(Decision::Deny);
    assert_eq!(
        got,
        vec![
            (
                "cargo".into(),
                domain("bad.org"),
                DecidedBy::Rule(Decision::Deny)
            ),
            (
                "cargo".into(),
                domain("good.org"),
                DecidedBy::Rule(Decision::Allow)
            ),
            ("cargo".into(), domain("new.org"), deny),
            ("cargo".into(), domain("good.org"), deny),
            ("cargo".into(), Request::Localhost(port), deny),
            (
                "cat".into(),
                Request::File {
                    kind: FileKind::Write,
                    path: path("/srv/out")
                },
                deny
            ),
        ]
    );
}
