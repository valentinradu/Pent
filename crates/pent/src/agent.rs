//! `agent.sock`: the one channel of the agent in the sandbox
//! (`docs/design/pent.md`, section 9).
//!
//! `pent run` makes the socket in a new directory next to the runtime
//! directory of pentd (`$XDG_RUNTIME_DIR/pent-agent-XXXXXX/agent.sock`), and
//! the sandbox gets it as an allowed Unix socket, named in
//! [`AGENT_SOCK_VAR`]. The socket lives as long as the run, also when pentd
//! restarts. The protocol is [`pent_rules::agent`]:
//!
//! - `denials`: `pent run` answers from its own list of refusals
//!   ([`DenialLog`]), so it works also without pentd.
//! - `deny ID` and `skip ID REASON`: `pent run` relays them to pentd on the
//!   connection of its session. pentd checks that the question belongs to
//!   that session, and a deny holds for this run and for the exact target.
//!
//! No request allows an access. The list of refusals is only for the agent:
//! no decision reads it.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use pent_rules::{AgentDenial, AgentReply, AgentRequest, DecidedBy, Mark, Request, Timestamp};
use tokio::io::{AsyncWriteExt as _, BufReader};
use tokio::net::{UnixListener, UnixStream};

use crate::commands::decide::Decider;

/// The variable that names `agent.sock` in the sandbox.
pub(crate) const AGENT_SOCK_VAR: &str = "PENT_AGENT_SOCK";

/// The most different refusals in the list of a run. A refusal of the same
/// access by the same program adds to the count of its entry.
pub(crate) const MAX_DENIALS: usize = 1024;

/// The most connections to `agent.sock` at one time. A later connection
/// closes at once, so the program cannot make `pent run` grow.
const MAX_CONNECTIONS: usize = 16;

/// How long a connection may wait for its next request, and how long a
/// reply may wait for the peer to read it. Then the connection closes, so
/// idle connections and peers that do not read cannot keep each place.
const IDLE: Duration = Duration::from_secs(30);

/// The pause after an error of `accept(2)`, so a lasting error (no free
/// descriptor) does not make the loop busy.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// One entry of the list.
struct Entry {
    denial: AgentDenial,
    /// The place of the entry in the order of the last refusal.
    seq: u64,
}

/// The refusals of one run, for the agent. The same access of the same
/// program is one entry with a count. When the list is full, the entry
/// with the oldest last refusal leaves it, and its count adds to
/// `dropped`.
pub(crate) struct DenialLog {
    /// The random code of the run in each [`Mark`].
    run: u64,
    /// The entries by access, then by program: a repeated refusal finds its
    /// entry with no copy of the access or of the program.
    entries: HashMap<Request, HashMap<String, Entry>>,
    /// The key of each entry by its place, oldest first.
    order: BTreeMap<u64, (String, Request)>,
    len: usize,
    next: u64,
    dropped: u64,
    /// The place of the last refusal of the newest entry that left the
    /// list. The oldest entry leaves first, so a request with a mark above
    /// this place lost nothing.
    last_dropped: Option<u64>,
}

impl Default for DenialLog {
    fn default() -> Self {
        Self {
            run: crate::daemon::random::draw(),
            entries: HashMap::new(),
            order: BTreeMap::new(),
            len: 0,
            next: 0,
            dropped: 0,
            last_dropped: None,
        }
    }
}

impl DenialLog {
    /// Add one decision. Only a refusal goes into the list.
    pub(crate) fn record(&mut self, program: &str, request: &Request, decided_by: DecidedBy) {
        if !decided_by.is_refusal() {
            return;
        }
        let seq = self.next;
        self.next = self.next.saturating_add(1);
        if let Some(entry) = self
            .entries
            .get_mut(request)
            .and_then(|by_program| by_program.get_mut(program))
        {
            if let Some(key) = self.order.remove(&entry.seq) {
                self.order.insert(seq, key);
            }
            entry.seq = seq;
            entry.denial.count = entry.denial.count.saturating_add(1);
            entry.denial.decided_by = decided_by;
            entry.denial.last = Timestamp::now();
            return;
        }
        if self.len >= MAX_DENIALS {
            if let Some((_, (old_program, old_request))) = self.order.pop_first() {
                if let Some(by_program) = self.entries.get_mut(&old_request) {
                    if let Some(gone) = by_program.remove(&old_program) {
                        self.dropped = self.dropped.saturating_add(gone.denial.count);
                        self.last_dropped = Some(gone.seq);
                        self.len = self.len.saturating_sub(1);
                    }
                    if by_program.is_empty() {
                        self.entries.remove(&old_request);
                    }
                }
            }
        }
        self.order
            .insert(seq, (program.to_string(), request.clone()));
        self.entries.entry(request.clone()).or_default().insert(
            program.to_string(),
            Entry {
                denial: AgentDenial {
                    program: program.to_string(),
                    request: request.clone(),
                    decided_by,
                    last: Timestamp::now(),
                    count: 1,
                },
                seq,
            },
        );
        self.len = self.len.saturating_add(1);
    }

    /// The entries, oldest last refusal first, and the number of refusals
    /// that left the list.
    pub(crate) fn list(&self) -> (Vec<AgentDenial>, u64) {
        let denials = self
            .order
            .values()
            .filter_map(|(program, request)| {
                self.entries
                    .get(request)
                    .and_then(|by_program| by_program.get(program))
            })
            .map(|e| e.denial.clone())
            .collect();
        (denials, self.dropped)
    }

    /// The entries with a refusal at or after `mark`, oldest last refusal
    /// first, the mark for the next call, and true when an entry with a
    /// refusal at or after `mark` left the list. An entry keeps its full
    /// count. The log keeps no mark: each client keeps its own.
    ///
    /// No mark, a mark of another run, or a place that this run did not
    /// reach yet starts at the first place: the reply then shows old
    /// refusals again, but it never hides a refusal.
    pub(crate) fn since(&self, mark: Option<Mark>) -> (Vec<AgentDenial>, Mark, bool) {
        let start = mark
            .filter(|m| m.run == self.run && m.place <= self.next)
            .map_or(0, |m| m.place);
        let denials = self
            .order
            .range(start..)
            .filter_map(|(_, (program, request))| {
                self.entries
                    .get(request)
                    .and_then(|by_program| by_program.get(program))
            })
            .map(|e| e.denial.clone())
            .collect();
        let lost = self.last_dropped.is_some_and(|seq| seq >= start);
        let next = Mark {
            run: self.run,
            place: self.next,
        };
        (denials, next, lost)
    }
}

/// The server of `agent.sock`. The socket and its directory go when the
/// value drops.
pub(crate) struct AgentServer {
    dir: PathBuf,
    path: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for AgentServer {
    fn drop(&mut self) {
        self.task.abort();
        // The run ends; a file that is gone already means nothing.
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// Make a new directory `pent-agent-CODE` in `parent`, with the mode 0700.
fn new_dir(parent: &Path) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut tries = 0_u32;
    loop {
        let code = pent_rules::SessionId(crate::daemon::random::fresh(|_| false));
        let dir = parent.join(format!("{}{code}", pent_rules::AGENT_DIR_PREFIX));
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && tries < 8 => {
                tries = tries.saturating_add(1);
            }
            Err(e) => return Err(e),
        }
    }
}

impl AgentServer {
    /// Make `agent.sock` in a new directory in `parent` (mode 0700), and
    /// serve it with `decider`.
    ///
    /// # Errors
    /// Returns the I/O error of the directory or of the socket.
    pub(crate) fn start(parent: &Path, decider: Arc<Decider>) -> std::io::Result<Self> {
        Self::start_with(parent, decider, IDLE)
    }

    /// [`AgentServer::start`] with the idle time `idle` of a connection.
    fn start_with(parent: &Path, decider: Arc<Decider>, idle: Duration) -> std::io::Result<Self> {
        let dir = new_dir(parent)?;
        let path = dir.join("agent.sock");
        let listener = match UnixListener::bind(&path) {
            Ok(listener) => listener,
            Err(e) => {
                // The directory is new and empty.
                let _ = std::fs::remove_dir(&dir);
                return Err(e);
            }
        };
        let own_uid = pent_settings::current_uid();
        let task = tokio::spawn(accept_loop(listener, decider, own_uid, idle));
        Ok(Self { dir, path, task })
    }

    /// The path of the socket.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

async fn accept_loop(listener: UnixListener, decider: Arc<Decider>, own_uid: u32, idle: Duration) {
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                tracing::debug!("agent.sock: no connection: {e}");
                tokio::time::sleep(ACCEPT_PAUSE).await;
                continue;
            }
        };
        if !crate::daemon::is_same_user(&stream, own_uid) {
            tracing::debug!("agent.sock refuses a peer of another user");
            continue;
        }
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            tracing::debug!("agent.sock has too many connections; one closes");
            continue;
        };
        let decider = Arc::clone(&decider);
        tokio::spawn(async move {
            connection(stream, &decider, idle).await;
            drop(slot);
        });
    }
}

/// Serve one connection until it ends, sends a line that is not a
/// request, waits longer than `idle` for its next request, or does not
/// read a reply in `idle`.
async fn connection(stream: UnixStream, decider: &Decider, idle: Duration) {
    let (read, mut write) = stream.into_split();
    let mut reader = BufReader::new(read);
    loop {
        // The shared bounded reader; the end, a bad line or a long wait
        // closes the connection.
        let text = match tokio::time::timeout(idle, crate::daemon::read_line(&mut reader)).await {
            Ok(Ok(Some(text))) => text,
            Ok(Ok(None) | Err(_)) | Err(_) => return,
        };
        let request = match AgentRequest::decode_line(&text) {
            Ok(request) => request,
            Err(e) => {
                tracing::debug!("agent.sock closes a connection: {e}");
                return;
            }
        };
        let mut out = String::new();
        for reply in replies(decider, request).await {
            match reply.encode_line() {
                Ok(line) => out.push_str(&line),
                Err(e) => tracing::debug!("agent.sock cannot send a reply: {e}"),
            }
        }
        match tokio::time::timeout(idle, write.write_all(out.as_bytes())).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => return,
        }
    }
}

/// The replies to one request.
async fn replies(decider: &Decider, request: AgentRequest) -> Vec<AgentReply> {
    match request {
        AgentRequest::Denials => {
            let (denials, dropped) = decider.agent_denials();
            let mut replies: Vec<AgentReply> =
                denials.into_iter().map(AgentReply::Denial).collect();
            replies.push(AgentReply::End { dropped });
            replies
        }
        AgentRequest::NewDenials(mark) => {
            let (denials, mark, lost) = decider.agent_new_denials(mark);
            let mut replies: Vec<AgentReply> =
                denials.into_iter().map(AgentReply::Denial).collect();
            replies.push(AgentReply::NewEnd { mark, lost });
            replies
        }
        AgentRequest::Deny(id) => vec![done(decider.agent_deny(id).await)],
        AgentRequest::Skip(skip) => vec![done(decider.agent_skip(skip).await)],
    }
}

fn done(outcome: crate::daemon::client::AgentOutcome) -> AgentReply {
    match outcome {
        Ok(()) => AgentReply::Done,
        Err(failure) => AgentReply::Failed(failure),
    }
}

/// The path of `agent.sock` when this process runs in the sandbox of
/// `pent run`.
pub(crate) fn agent_socket() -> Option<PathBuf> {
    std::env::var_os(AGENT_SOCK_VAR)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Send `request` on `agent.sock` at `socket`, and read the replies until
/// the last one (`End`, `NewEnd`, `Done` or `Failed`).
///
/// # Errors
/// Returns `CliError::Other` when the socket is not reachable or a reply
/// is not valid.
pub(crate) async fn call(
    socket: &Path,
    request: &AgentRequest,
) -> Result<Vec<AgentReply>, crate::error::CliError> {
    use crate::error::CliError;
    let failed = |e: &dyn std::fmt::Display| {
        CliError::Other(format!("agent.sock ({}): {e}", socket.display()))
    };
    let line = request.encode_line().map_err(|e| failed(&e))?;
    let mut stream = UnixStream::connect(socket).await.map_err(|e| failed(&e))?;
    stream
        .write_all(line.as_bytes())
        .await
        .map_err(|e| failed(&e))?;
    let mut reader = BufReader::new(stream);
    let mut replies = Vec::new();
    loop {
        // A bounded line, as each reader of a socket of pent.
        let Some(text) = crate::daemon::read_line(&mut reader)
            .await
            .map_err(|e| failed(&e))?
        else {
            // pent run closes the connection for several causes: a request that
            // it cannot decode, the limit of connections, the idle time, or
            // its end.
            return Err(failed(
                &"pent run closed the connection before the reply (one possible \
                  cause: the pent binary and pent run have different versions)",
            ));
        };
        let reply = AgentReply::decode_line(&text).map_err(|e| failed(&e))?;
        let last = matches!(
            reply,
            AgentReply::End { .. }
                | AgentReply::NewEnd { .. }
                | AgentReply::Done
                | AgentReply::Failed(_)
        );
        replies.push(reply);
        if last {
            return Ok(replies);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests {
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
        let server =
            AgentServer::start_with(tmp.path(), decider, Duration::from_millis(500)).unwrap();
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
        let server =
            AgentServer::start_with(tmp.path(), decider, Duration::from_millis(500)).unwrap();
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
}
