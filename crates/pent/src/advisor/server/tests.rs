use super::*;
use crate::advisor::Advisor;
use pent_rules::{Class, FileKind, Request, RuleKey, RulePath};
use std::net::TcpListener;

/// A fake server: it takes one connection, reads one request, sends
/// `reply`, waits `hold`, and closes. The thread gives back the request.
fn fake(reply: Vec<u8>, hold: Duration) -> (AdvisorServer, std::thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = AdvisorServer::try_from(format!("http://127.0.0.1:{port}")).unwrap();
    let thread = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut raw = Vec::new();
        let mut chunk = [0_u8; 4096];
        while !request_is_whole(&raw) {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
            }
        }
        // The client can close first (a reply that is too long); the
        // test checks the side of the client.
        let _ = stream.write_all(&reply);
        std::thread::sleep(hold);
        String::from_utf8_lossy(&raw).into_owned()
    });
    (server, thread)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn request_is_whole(raw: &[u8]) -> bool {
    let Some(end) = find(raw, b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
    let length: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length: "))
        .map_or(0, |n| n.trim().parse().unwrap());
    raw.len() >= end + 4 + length
}

fn ok(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn answer(content: &str) -> String {
    serde_json::json!({ "choices": [{ "message": { "role": "assistant", "content": content } }] })
        .to_string()
}

fn advisor(server: AdvisorServer) -> ServerAdvisor {
    ServerAdvisor::new(
        server,
        Some(AdvisorModel::try_from("qwen".to_string()).unwrap()),
        Some(ApiKey("k3y".to_string())),
    )
    .with_timeout(Duration::from_millis(500))
}

fn path(p: &str) -> RulePath {
    RulePath::new(p).unwrap()
}

struct Fixture {
    key: RuleKey,
    request: Request,
}

fn fixture() -> Fixture {
    Fixture {
        key: "cargo".parse().unwrap(),
        request: Request::File {
            kind: FileKind::Read,
            path: path("/home/u/a/b"),
        },
    }
}

fn advise(
    advisor: &ServerAdvisor,
    f: &Fixture,
) -> Result<crate::advisor::advice::Opinion, AdvisorError> {
    let case = Case {
        key: &f.key,
        command: &[],
        program: "cat",
        request: &f.request,
        class: Class::Normal,
        rules: &[],
        reason: None,
        content: None,
    };
    advisor.annotate(&case)
}

#[test]
fn an_annotation_goes_with_its_grammar_and_comes_back_parsed() {
    let (server, thread) = fake(
        ok(&answer("allow: A file of the workspace; cat reads it.")),
        Duration::ZERO,
    );
    let got = advise(&advisor(server), &fixture()).unwrap();
    assert_eq!(got.note.as_str(), "A file of the workspace; cat reads it.");
    assert_eq!(got.recommendation, pent_rules::Decision::Allow);
    let request = thread.join().unwrap();
    assert!(
        request.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(
        request.contains("\r\nAuthorization: Bearer k3y\r\n"),
        "{request}"
    );
    assert!(request.contains("\r\nConnection: close\r\n"), "{request}");
    let body: serde_json::Value =
        serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(body["model"], "qwen");
    assert_eq!(body["grammar"], advice::grammar());
    assert_eq!(body["temperature"], 0);
    assert_eq!(body["max_tokens"], MAX_ANSWER_TOKENS);
    assert_eq!(body["repeat_penalty"], REPEAT_PENALTY);
    assert_eq!(body["messages"][0]["content"], advice::INSTRUCTIONS);
    let case: serde_json::Value =
        serde_json::from_str(body["messages"][1]["content"].as_str().unwrap()).unwrap();
    assert_eq!(case["program"], "cat");
}

#[test]
fn a_chunked_answer_is_read_and_parsed() {
    let body = answer("deny: The command names another file.");
    let (head, tail) = body.split_at(body.len() / 2);
    let reply = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{head}\r\n{:x};x=y\r\n{tail}\r\n0\r\n\r\n",
            head.len(),
            tail.len()
        );
    let (server, thread) = fake(reply.into_bytes(), Duration::ZERO);
    let got = advise(&advisor(server), &fixture()).unwrap();
    assert_eq!(got.note.as_str(), "The command names another file.");
    assert_eq!(got.recommendation, pent_rules::Decision::Deny);
    thread.join().unwrap();
}

/// A server that sends garbage, an error, a long reply, or nothing
/// gives an error, never an answer, and never a wait past the limit.
#[test]
fn a_bad_server_gives_an_error_and_no_answer() {
    let f = fixture();
    let status =
        b"HTTP/1.1 401 Unauthorized\r\n\r\n{\"error\":{\"message\":\"Invalid API Key\\u001b[2J\"}}"
            .to_vec();
    let mut long = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    long.resize(MAX_REPLY + 16, b'x');
    let cases: Vec<(Vec<u8>, Duration, &str)> = vec![
        (b"hello\r\n\r\n".to_vec(), Duration::ZERO, "Reply"),
        (b"HTTP/1.1 200 OK".to_vec(), Duration::ZERO, "Reply"),
        (status, Duration::ZERO, "Status"),
        (ok("{\"choices\":[]}"), Duration::ZERO, "Reply"),
        (ok("not json"), Duration::ZERO, "Reply"),
        (ok(&answer("")), Duration::ZERO, "Infer"),
        (ok(&answer("two\nlines of text.")), Duration::ZERO, "Infer"),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n".to_vec(),
            Duration::ZERO,
            "Reply",
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n{}".to_vec(),
            Duration::ZERO,
            "Reply",
        ),
        (long, Duration::ZERO, "Io"),
        (Vec::new(), Duration::from_secs(2), "Io"),
    ];
    for (reply, hold, want) in cases {
        let shown = String::from_utf8_lossy(&reply[..reply.len().min(60)]).into_owned();
        let (server, thread) = fake(reply, hold);
        let started = Instant::now();
        let got = advise(&advisor(server), &f);
        assert!(started.elapsed() < Duration::from_millis(1500), "{shown}");
        let kind = match &got {
            Err(AdvisorError::Reply(_) | AdvisorError::Http(_)) => "Reply",
            Err(AdvisorError::Status {
                status: 401,
                message,
            }) => {
                assert_eq!(message, "Invalid API Key\\u{1b}[2J");
                "Status"
            }
            Err(AdvisorError::Infer(_)) => "Infer",
            Err(AdvisorError::Io { .. }) => "Io",
            _ => "Other",
        };
        assert_eq!(kind, want, "{shown}: {got:?}");
        thread.join().unwrap();
    }
}

/// A server that sends a whole reply and keeps the connection open
/// does not hold the read until the deadline.
#[test]
fn a_whole_reply_ends_the_read_on_an_open_connection() {
    let (server, thread) = fake(ok(&answer("allow: It fits.")), Duration::from_secs(2));
    let started = Instant::now();
    let got = advise(&advisor(server), &fixture());
    assert!(got.is_ok(), "{got:?}");
    assert!(
        started.elapsed() < Duration::from_millis(400),
        "{:?}",
        started.elapsed()
    );
    thread.join().unwrap();
}

/// A server that takes the connection and reads nothing cannot hold
/// the write past the deadline.
#[test]
fn a_server_that_reads_nothing_cannot_hold_the_write() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let thread = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        std::thread::sleep(Duration::from_secs(3));
        drop(stream);
    });
    let mut stream = TcpStream::connect(addr).unwrap();
    let started = Instant::now();
    let big = vec![b'x'; 64 * 1024 * 1024];
    let got = write_request(&mut stream, &big, started + Duration::from_millis(300));
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "{:?}",
        started.elapsed()
    );
    assert!(got.is_err(), "{got:?}");
    drop(stream);
    thread.join().unwrap();
}

/// `localhost` reaches a server that listens only on `[::1]`.
#[test]
fn localhost_reaches_a_server_on_ipv6_only() {
    let Ok(listener) = TcpListener::bind("[::1]:0") else {
        eprintln!("skip: no IPv6 loopback on this machine");
        return;
    };
    let port = listener.local_addr().unwrap().port();
    let thread = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut chunk = [0_u8; 4096];
        let mut raw = Vec::new();
        while !request_is_whole(&raw) {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
            }
        }
        stream.write_all(&ok(r#"{"data":[{"id":"v6"}]}"#)).unwrap();
    });
    // Nothing listens on this port of 127.0.0.1, so the first address
    // refuses, and pent tries `[::1]`.
    let server = AdvisorServer::try_from(format!("http://localhost:{port}")).unwrap();
    assert_eq!(advisor(server).models().unwrap(), ["v6"]);
    thread.join().unwrap();
}

#[test]
fn no_server_on_the_port_gives_an_error_of_the_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let server = AdvisorServer::try_from(format!("http://127.0.0.1:{port}")).unwrap();
    let got = advisor(server).models();
    assert!(matches!(got, Err(AdvisorError::Io { .. })), "{got:?}");
}

#[test]
fn the_models_of_the_server_are_listed() {
    let (server, thread) = fake(
        ok(r#"{"object":"list","data":[{"id":"qwen"},{"id":"evil\u001b]0;x"},{"x":1}]}"#),
        Duration::ZERO,
    );
    assert_eq!(
        advisor(server).models().unwrap(),
        ["qwen", "evil\u{1b}]0;x"]
    );
    assert!(thread
        .join()
        .unwrap()
        .starts_with("GET /v1/models HTTP/1.1\r\n"));
}

/// The key goes into a header: a key with a line break or a space in
/// it is refused, so it cannot add a header.
#[test]
fn the_api_key_is_one_word_from_an_absolute_file() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("api-key");
    std::fs::write(&file, "s3cret-key\n").unwrap();
    let key = ApiKey::read(&file).unwrap();
    assert_eq!(key.0, "s3cret-key");
    assert_eq!(format!("{key:?}"), "ApiKey(..)");
    for bad in ["", "\n", "a\r\nX-Evil: 1", "a b", "k\u{e9}y"] {
        std::fs::write(&file, bad).unwrap();
        assert!(
            matches!(ApiKey::read(&file), Err(AdvisorError::Key { .. })),
            "{bad:?}"
        );
    }
    std::fs::write(&file, "k".repeat(5000)).unwrap();
    assert!(ApiKey::read(&file).is_err());
    assert!(ApiKey::read(Path::new("api-key")).is_err());
    assert!(ApiKey::read(&tmp.path().join("none")).is_err());
}
