//! The advisor through a llama.cpp server. With
//! `PENT_TEST_ADVISOR_SERVER` (and `PENT_TEST_ADVISOR_MODEL`, and
//! `PENT_TEST_ADVISOR_KEY_FILE` when the server has a key) the tests ask that
//! server. Else they ask a fake server in the test, which gives fixed
//! answers: the tests then check the path from pentd to the server and
//! back, not the sense of a model.

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::process::Stdio;
use std::time::{Duration, Instant};

use crate::common;
use crate::common::e2e::{have_tools, sandbox_ready, stdout, TestEnv, TestResult};
use crate::support::{question_for, Reap, Runtime};

/// The answer of the fake server: an opinion, then the note.
const FAKE_ADVICE: &str = "allow: A file of the home directory; the command names it.";

/// The note in `FAKE_ADVICE`.
const FAKE_NOTE: &str = "A file of the home directory; the command names it.";

/// The `[advisor]` section of a test, with the server of the environment
/// or a fake one, and `true` for a fake server.
fn advisor_section() -> Result<(String, bool), common::e2e::BoxError> {
    if let Ok(server) = std::env::var("PENT_TEST_ADVISOR_SERVER") {
        let mut section = format!("[advisor]\nserver = {server:?}\n");
        if let Ok(model) = std::env::var("PENT_TEST_ADVISOR_MODEL") {
            section.push_str(&format!("model = {model:?}\n"));
        }
        if let Ok(key) = std::env::var("PENT_TEST_ADVISOR_KEY_FILE") {
            section.push_str(&format!("api_key_file = {key:?}\n"));
        }
        return Ok((section, false));
    }
    let url = fake_server()?;
    Ok((
        format!("[advisor]\nserver = {url:?}\nmodel = \"fake\"\n"),
        true,
    ))
}

/// Start a fake llama.cpp server on loopback, and return its URL. It
/// answers each request of `/v1/chat/completions` with [`FAKE_ADVICE`].
/// The thread lives until the end of the test process.
fn fake_server() -> Result<String, common::e2e::BoxError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}", listener.local_addr()?);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            read_request(&mut stream);
            let reply = serde_json::json!({
                "choices": [{ "message": { "role": "assistant", "content": FAKE_ADVICE } }]
            })
            .to_string();
            // A client that left early is not an error of the fake.
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{reply}",
                reply.len()
            );
        }
    });
    Ok(url)
}

/// One request: the headers, and a body of `Content-Length` bytes.
fn read_request(stream: &mut std::net::TcpStream) -> String {
    let mut raw = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let text = String::from_utf8_lossy(&raw).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .and_then(|n| n.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            if body.len() >= length {
                return text;
            }
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return String::from_utf8_lossy(&raw).into_owned(),
            Ok(n) => raw.extend_from_slice(chunk.get(..n).unwrap_or_default()),
        }
    }
}

/// With `[advisor] server` in the global `pent.toml`, pentd asks the
/// server about a question of a real run, and `pent questions --json`
/// shows its advice next to the open question. The advice decides
/// nothing: the human answers.
#[test]
fn the_advisor_advises_on_a_question_of_a_real_run() -> TestResult {
    let test = "the_advisor_advises_on_a_question_of_a_real_run";
    if !have_tools(test, &["sh", "cat"]) || !sandbox_ready(test) {
        return Ok(());
    }
    let rt = Runtime::new()?;
    let env = TestEnv::new()?;
    let config = env.config_dir().join("pent");
    std::fs::create_dir_all(&config)?;
    let (section, fake) = advisor_section()?;
    std::fs::write(config.join("pent.toml"), section)?;
    let mut daemon = rt.pent(&["daemon"]);
    daemon
        .env("HOME", &env.home)
        .env("XDG_CONFIG_HOME", env.config_dir());
    if let Some(log) = std::env::var_os("PENT_TEST_PENTD_LOG") {
        daemon
            .env("RUST_LOG", "debug")
            .stderr(std::fs::File::create(log)?);
    }
    let _pentd = Reap(daemon.spawn()?);
    assert!(rt.wait_for_socket());
    let notes = env.write_home("notes.txt", "NOTES\n")?;
    let notes = notes.to_str().ok_or("the path is not UTF-8")?.to_string();
    let run = env
        .command(&["run", "-w", "--key", "advised", "--", "cat", &notes])
        .env("XDG_RUNTIME_DIR", rt.xdg())
        .env("PENT_QUESTION_LIMIT_MS", "120000")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let advised = (|| -> Result<pent_rules::Advice, common::e2e::BoxError> {
        let code = question_for(&rt, &format!("read {notes}"))?;
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let out = rt
                .pent(&["questions", "--json"])
                .stdout(Stdio::piped())
                .output()?;
            let advice = stdout(&out)
                .lines()
                .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                .filter_map(|v| {
                    serde_json::from_value::<pent_rules::Advice>(v.get("advice")?.clone()).ok()
                })
                .find(|a| a.id.to_string() == code);
            if let Some(advice) = advice {
                // The advice decides nothing: the question waits.
                let answer = rt.pent(&["allow", &code]).output()?;
                assert!(answer.status.success(), "{answer:?}");
                return Ok(advice);
            }
            if Instant::now() > deadline {
                return Err("no advice of the advisor in 120 s".into());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    })();
    let out = run.wait_with_output()?;
    let advice = match advised {
        Ok(advice) => advice,
        Err(e) => return Err(format!("{e}; the run gave {out:?}").into()),
    };
    if fake {
        assert_eq!(advice.note.as_str(), FAKE_NOTE);
        assert_eq!(advice.recommendation, Some(pent_rules::Decision::Allow));
    }
    assert!(!advice.note.as_str().is_empty());
    assert_eq!(stdout(&out), "NOTES\n", "{out:?}");
    Ok(())
}
