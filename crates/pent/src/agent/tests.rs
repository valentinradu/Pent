
use super::*;
use pent_rules::{Decision, FileKind, QuestionId, RulePath};

fn read(path: &str) -> Request {
    Request::File {
        kind: FileKind::Read,
        path: RulePath::new(path).unwrap(),
    }
}

/// At most `MAX_CONNECTIONS` connections at one time: a later one
/// closes at once. An idle connection closes after its time, so its
/// place is free again. The drop removes the socket and its directory.
#[tokio::test]
async fn an_idle_connection_frees_its_place_and_the_drop_removes_the_socket() {
    let tmp = tempfile::tempdir().unwrap();
    let key: pent_rules::RuleKey = "agent".parse().unwrap();
    let decider = Arc::new(Decider::new(
        pent_rules::RuleSet::new(key.clone()),
        pent_rules::RuleSet::new(key),
        None,
        None,
    ));
    let server = AgentServer::start_with(tmp.path(), decider, Duration::from_millis(500)).unwrap();
    let mut idle = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        idle.push(UnixStream::connect(server.path()).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(call(server.path(), &AgentRequest::Denials).await.is_err());
    tokio::time::sleep(Duration::from_millis(700)).await;
    let replies = call(server.path(), &AgentRequest::Denials).await.unwrap();
    assert_eq!(replies, [AgentReply::End { dropped: 0 }]);
    let dir = server.path().parent().unwrap().to_path_buf();
    assert!(dir.starts_with(tmp.path()));
    drop(server);
    assert!(!dir.exists());
}

/// A peer that sends requests and never reads the replies fills the
/// socket, and the write of a reply waits. After `idle` the connection
/// closes, so such peers cannot keep each place.
#[tokio::test]
async fn a_peer_that_does_not_read_frees_its_place() {
    let tmp = tempfile::tempdir().unwrap();
    let key: pent_rules::RuleKey = "agent".parse().unwrap();
    let decider = Arc::new(Decider::new(
        pent_rules::RuleSet::new(key.clone()),
        pent_rules::RuleSet::new(key),
        None,
        None,
    ));
    let server = AgentServer::start_with(tmp.path(), decider, Duration::from_millis(500)).unwrap();
    let line = AgentRequest::Denials.encode_line().unwrap().repeat(1000);
    let mut stalled = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        let mut stream = UnixStream::connect(server.path()).await.unwrap();
        let line = line.clone();
        // The peer only writes; the loop ends when pent closes.
        stalled.push(tokio::spawn(async move {
            while stream.write_all(line.as_bytes()).await.is_ok() {}
            stream
        }));
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let call = call(server.path(), &AgentRequest::Denials);
    let replies = tokio::time::timeout(Duration::from_secs(5), call).await;
    assert!(
        matches!(&replies, Ok(Ok(r)) if r[..] == [AgentReply::End { dropped: 0 }]),
        "no place is free: {replies:?}"
    );
    for task in stalled {
        task.abort();
    }
}

#[test]
fn the_same_refusal_is_one_entry_with_a_count() {
    let mut log = DenialLog::default();
    let deny = DecidedBy::Rule(Decision::Deny);
    log.record("cat", &read("/home/u/a"), deny);
    log.record("cat", &read("/home/u/b"), deny);
    log.record("cat", &read("/home/u/a"), deny);
    // An allow is no refusal.
    log.record("cat", &read("/home/u/c"), DecidedBy::Rule(Decision::Allow));
    let (list, dropped) = log.list();
    assert_eq!(dropped, 0);
    let seen: Vec<(Request, u64)> = list.iter().map(|d| (d.request.clone(), d.count)).collect();
    // The order is the order of the last refusal.
    assert_eq!(seen, [(read("/home/u/b"), 1), (read("/home/u/a"), 2)]);
    // Another program is another entry.
    log.record("ls", &read("/home/u/a"), deny);
    assert_eq!(log.list().0.len(), 3);
}

/// `pent denials --new`: only the entries with a refusal at or after
/// the mark of the client, so a hook after each tool call does not
/// repeat old lines. The log keeps no mark, so a second client does not
/// take the refusals of the first.
#[test]
fn the_new_refusals_are_the_ones_after_the_mark_of_the_client() {
    let mut log = DenialLog::default();
    let deny = DecidedBy::Rule(Decision::Deny);
    log.record("cat", &read("/home/u/a"), deny);
    log.record("cat", &read("/home/u/b"), deny);
    let (new, mark, lost) = log.since(None);
    assert_eq!((new.len(), lost), (2, false));
    assert_eq!(
        log.since(Some(mark)),
        (Vec::new(), mark, false),
        "nothing new"
    );
    // A refusal again of an old entry shows it again, with its count.
    log.record("cat", &read("/home/u/a"), deny);
    log.record("cat", &read("/home/u/c"), deny);
    let (new, next, lost) = log.since(Some(mark));
    let seen: Vec<(Request, u64)> = new.iter().map(|d| (d.request.clone(), d.count)).collect();
    assert_eq!(seen, [(read("/home/u/a"), 2), (read("/home/u/c"), 1)]);
    assert!(!lost);
    // Another client with the old mark gets the same entries: a call
    // does not move a mark.
    assert_eq!(log.since(Some(mark)).0, new);
    // A mark of an earlier run, or a place that this run did not reach,
    // hides nothing: the reply starts at the first place.
    let all = log.since(None).0;
    assert_eq!(all.len(), 3);
    let other_run = Mark {
        run: next.run.wrapping_add(1),
        place: 1,
    };
    assert_eq!(log.since(Some(other_run)).0, all);
    let ahead = Mark {
        run: next.run,
        place: next.place.saturating_add(1),
    };
    assert_eq!(log.since(Some(ahead)).0, all);
    // An entry that the last call showed and that leaves the list later
    // is no loss for the next call.
    let mark = next;
    for i in 0..MAX_DENIALS {
        log.record("ls", &read(&format!("/home/u/{i}")), deny);
    }
    let (new, mark, lost) = log.since(Some(mark));
    assert_eq!(
        (new.len(), lost),
        (MAX_DENIALS, false),
        "the old entries were shown before"
    );
    // A new entry that left the list before the call is a loss.
    for i in 0..=MAX_DENIALS {
        log.record("rm", &read(&format!("/home/u/{i}")), deny);
    }
    let (new, _, lost) = log.since(Some(mark));
    assert_eq!((new.len(), lost), (MAX_DENIALS, true));
}

#[test]
fn a_full_list_drops_the_oldest_entry_and_counts_its_refusals() {
    let mut log = DenialLog::default();
    let deny = DecidedBy::Base(Decision::Deny);
    let q: QuestionId = "k3m9tx".parse().unwrap();
    // The first entry has three refusals, and its last one is a deadline.
    for _ in 0..2 {
        log.record("cat", &read("/home/u/first"), deny);
    }
    log.record(
        "cat",
        &read("/home/u/first"),
        DecidedBy::Deadline { question: q },
    );
    for i in 1..MAX_DENIALS {
        log.record("cat", &read(&format!("/home/u/{i}")), deny);
    }
    let (list, dropped) = log.list();
    assert_eq!((list.len(), dropped), (MAX_DENIALS, 0));
    assert!(matches!(
        list.first(),
        Some(d) if d.request == read("/home/u/first")
            && d.count == 3
            && d.decided_by == DecidedBy::Deadline { question: q }
    ));
    // A new refusal of the oldest entry moves it to the end.
    log.record("cat", &read("/home/u/first"), deny);
    log.record("cat", &read("/home/u/new"), deny);
    let (list, dropped) = log.list();
    assert_eq!((list.len(), dropped), (MAX_DENIALS, 1));
    assert!(!list.iter().any(|d| d.request == read("/home/u/1")));
    assert!(list.iter().any(|d| d.request == read("/home/u/first")));
    assert!(matches!(list.last(), Some(d) if d.request == read("/home/u/new")));
}
