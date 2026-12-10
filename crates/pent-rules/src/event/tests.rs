use super::*;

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
