//! The backend of the advisor: a local llama.cpp server (`llama-server`, for
//! example under `llama-swap`), reached over loopback with plain HTTP
//! (`docs/design/pent.md`, section 8.1).
//!
//! pentd sends the messages and the grammar of [`super::advice`] to the
//! OpenAI-compatible `/v1/chat/completions`, with greedy sampling, and
//! reads the text of the answer with the parsers of [`super::advice`].
//! pentd talks only to a server of its own user or of root
//! ([`super::peer`]). The server is still untrusted: another process of
//! the user can serve the port. So the reply has a limit of bytes and of
//! time, `super::http::parse_reply` reads it, and the parsers check the
//! answer again.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use pent_settings::{AdvisorModel, AdvisorServer};

use super::advice::{self, Case};
use super::AdvisorError;

/// The most time to connect to the server.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// The most time for one answer, from the connection to the last byte. The
/// server can load the model first (`llama-swap`): the first answer of
/// Qwen3.6-35B-A3B took 62 s (`docs/testing/advisor-models.md`). The answer
/// decides nothing, so a long wait only holds a place of the advisor.
pub(crate) const ANSWER_TIMEOUT: Duration = Duration::from_secs(120);

/// The most bytes of a reply of the server.
const MAX_REPLY: usize = 1024 * 1024;

/// The most bytes of the error message of the server in the log.
const MAX_ERROR_MESSAGE: usize = 200;

/// The most tokens of an annotation: one sentence of at most
/// [`pent_rules::MAX_NOTE_LEN`] bytes.
const MAX_ANSWER_TOKENS: u32 = 96;

/// The repeat penalty, and the tokens that it looks back on: it keeps a
/// small model out of a loop of one word.
const REPEAT_PENALTY: f64 = 1.3;
const REPEAT_LAST: u32 = 64;

/// The most bytes of the API key file.
const MAX_KEY_FILE: u64 = 4096;

/// The API key of the server. It never goes to the log.
#[derive(Clone)]
pub(crate) struct ApiKey(String);

impl std::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApiKey(..)")
    }
}

impl ApiKey {
    /// Read the key from `path`: one word of visible ASCII characters, with
    /// space around it. The key goes into a header, so a line break in it
    /// cannot add a header.
    ///
    /// # Errors
    /// Returns `AdvisorError::Key` when the file cannot be read, is too large,
    /// or holds no key of that form.
    pub(crate) fn read(path: &Path) -> Result<Self, AdvisorError> {
        let bad = |reason: String| AdvisorError::Key {
            path: path.to_path_buf(),
            reason,
        };
        if !path.is_absolute() {
            return Err(bad("the path must be absolute or start with ~".to_string()));
        }
        let file = std::fs::File::open(path).map_err(|e| bad(e.to_string()))?;
        let mut text = String::new();
        file.take(MAX_KEY_FILE.saturating_add(1))
            .read_to_string(&mut text)
            .map_err(|e| bad(e.to_string()))?;
        if text.len() > usize::try_from(MAX_KEY_FILE).unwrap_or(usize::MAX) {
            return Err(bad(format!("the file has more than {MAX_KEY_FILE} bytes")));
        }
        let key = text.trim();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(bad(
                "the file holds no key of visible characters".to_string()
            ));
        }
        Ok(Self(key.to_string()))
    }
}

/// Whether a chat request sends the repeat penalty. pentd always sends it;
/// only the diagnostic test of a model sends none.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Penalty {
    /// The repeat penalty of pentd.
    On,
    /// No repeat penalty.
    #[cfg(test)]
    Off,
}

/// The advisor behind a llama.cpp server.
#[derive(Debug, Clone)]
pub(crate) struct ServerAdvisor {
    server: AdvisorServer,
    model: Option<AdvisorModel>,
    key: Option<ApiKey>,
    timeout: Duration,
}

impl ServerAdvisor {
    /// An advisor on `server`, with the model `model` and the API key `key`.
    pub(crate) const fn new(
        server: AdvisorServer,
        model: Option<AdvisorModel>,
        key: Option<ApiKey>,
    ) -> Self {
        Self {
            server,
            model,
            key,
            timeout: ANSWER_TIMEOUT,
        }
    }

    /// The same advisor with another limit of time for each answer.
    #[cfg(test)]
    pub(crate) const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The names of the models on the server (`GET /v1/models`), as the
    /// server sends them: untrusted text, which a screen shows only through
    /// `pent_rules::safe`. With `llama-swap` the list holds each model
    /// that it can load, and the call loads none.
    ///
    /// # Errors
    /// Returns the error of the connection or of the reply.
    pub(crate) fn models(&self) -> Result<Vec<String>, AdvisorError> {
        let reply = self.call("GET", "/v1/models", None)?;
        let models = reply
            .get("data")
            .and_then(serde_json::Value::as_array)
            .ok_or(AdvisorError::Reply("no list of models"))?;
        Ok(models
            .iter()
            .filter_map(|m| m.get("id").and_then(serde_json::Value::as_str))
            .map(str::to_string)
            .collect())
    }

    /// The text of one answer of the model, forced by `grammar`.
    fn complete(
        &self,
        system: &str,
        user: &str,
        grammar: &str,
        max_tokens: u32,
    ) -> Result<String, AdvisorError> {
        self.send_chat(&self.chat_body(system, user, Some(grammar), Penalty::On, max_tokens))
    }

    /// The same request with no grammar or no repeat penalty, for the
    /// diagnostic test of a model. pentd always sends both.
    #[cfg(test)]
    pub(crate) fn complete_with(
        &self,
        system: &str,
        user: &str,
        grammar: Option<&str>,
        penalty: Penalty,
        max_tokens: u32,
    ) -> Result<String, AdvisorError> {
        self.send_chat(&self.chat_body(system, user, grammar, penalty, max_tokens))
    }

    /// One request of the diagnostic test: any method and path. pentd uses
    /// only the paths of [`ServerAdvisor::models`] and of an annotation.
    #[cfg(test)]
    pub(crate) fn call_for_test(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<serde_json::Value, AdvisorError> {
        self.call(method, path, body)
    }

    /// The body of a chat request.
    fn chat_body(
        &self,
        system: &str,
        user: &str,
        grammar: Option<&str>,
        penalty: Penalty,
        max_tokens: u32,
    ) -> serde_json::Value {
        let mut body = serde_json::json!({
            "messages": [
                { "role": "system", "content": system },
                { "role": "user", "content": user },
            ],
            "temperature": 0,
            "max_tokens": max_tokens,
            "stream": false,
            // A model that thinks first (Qwen3) writes the answer at once:
            // the grammar holds no room for the thoughts. Inkling 2 Mini
            // thinks in each case, also with `reasoning_effort` "none", so
            // it cannot run with this grammar (`docs/testing/advisor-models.md`).
            "chat_template_kwargs": { "enable_thinking": false },
        });
        if let Some(object) = body.as_object_mut() {
            if let Some(grammar) = grammar {
                object.insert("grammar".to_string(), grammar.into());
            }
            if matches!(penalty, Penalty::On) {
                object.insert("repeat_penalty".to_string(), REPEAT_PENALTY.into());
                object.insert("repeat_last_n".to_string(), REPEAT_LAST.into());
            }
            if let Some(model) = &self.model {
                object.insert("model".to_string(), model.as_str().into());
            }
        }
        body
    }

    /// Send the chat request `body`, and return the text of the answer.
    fn send_chat(&self, body: &serde_json::Value) -> Result<String, AdvisorError> {
        let reply = self.call("POST", "/v1/chat/completions", Some(&body.to_string()))?;
        reply
            .get("choices")
            .and_then(|c| c.get(0))
            .and_then(|c| c.get("message"))
            .and_then(|m| m.get("content"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
            .ok_or(AdvisorError::Reply("no text in the answer"))
    }

    /// One HTTP request to the server, and its reply as JSON.
    fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<serde_json::Value, AdvisorError> {
        let io = |source: std::io::Error| AdvisorError::Io {
            server: self.server.url().to_string(),
            source,
        };
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or(AdvisorError::Reply("the limit of time is too large"))?;
        let (mut stream, addr) = connect(self.server.addrs()).map_err(io)?;
        // The key and the case go only to a server of this user or of root.
        super::peer::check(&stream, pent_settings::current_uid())?;
        let text = request(method, path, addr, self.key.as_ref(), body);
        write_request(&mut stream, text.as_bytes(), deadline).map_err(io)?;
        let raw = read_reply(&mut stream, deadline).map_err(io)?;
        let super::http::HttpReply { status, body } = super::http::parse_reply(&raw)?;
        let json: Option<serde_json::Value> = serde_json::from_slice(&body).ok();
        if status != 200 {
            let message = json
                .as_ref()
                .and_then(|j| j.get("error"))
                .and_then(|e| e.get("message").or(Some(e)))
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            return Err(AdvisorError::Status {
                status,
                message: pent_rules::safe(&advice::cut(message, MAX_ERROR_MESSAGE)).into_owned(),
            });
        }
        json.ok_or(AdvisorError::Reply("the body is not JSON"))
    }
}

impl super::Advisor for ServerAdvisor {
    fn annotate(&self, case: &Case<'_>) -> Result<pent_rules::AdvisorNote, AdvisorError> {
        let text = self.complete(
            advice::INSTRUCTIONS,
            &advice::case_json(case),
            &advice::grammar(),
            MAX_ANSWER_TOKENS,
        )?;
        advice::parse(&text)
            .ok_or_else(|| AdvisorError::Infer(pent_rules::safe(&text).into_owned()))
    }
}

/// Connect to the first address of `addrs` that answers (`localhost` has
/// two: `127.0.0.1`, then `[::1]`).
fn connect(addrs: &[SocketAddr]) -> std::io::Result<(TcpStream, SocketAddr)> {
    let mut last = std::io::Error::new(std::io::ErrorKind::NotFound, "no address");
    for addr in addrs {
        match TcpStream::connect_timeout(addr, CONNECT_TIMEOUT) {
            Ok(stream) => return Ok((stream, *addr)),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// The text of an HTTP/1.1 request. The connection closes after the reply,
/// so the reply ends at the end of the stream.
fn request(
    method: &str,
    path: &str,
    addr: SocketAddr,
    key: Option<&ApiKey>,
    body: Option<&str>,
) -> String {
    let mut text = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(key) = key {
        text.push_str(&format!("Authorization: Bearer {}\r\n", key.0));
    }
    if let Some(body) = body {
        text.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ));
    } else {
        text.push_str("\r\n");
    }
    text
}

/// Write `bytes` until `deadline`: the limit of time holds from the
/// connection to the last byte of the reply.
fn write_request(
    stream: &mut TcpStream,
    mut bytes: &[u8],
    deadline: Instant,
) -> std::io::Result<()> {
    while !bytes.is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the server does not take the request in time",
            ));
        }
        stream.set_write_timeout(Some(left))?;
        match stream.write(bytes) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "the server closed the connection",
                ))
            }
            Ok(n) => bytes = bytes.get(n..).unwrap_or_default(),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Read the reply until it is whole ([`super::http::ReplyEnd`]) or the
/// stream ends, at most [`MAX_REPLY`] bytes, until `deadline`.
fn read_reply(stream: &mut TcpStream, deadline: Instant) -> std::io::Result<Vec<u8>> {
    let mut raw = Vec::new();
    let mut chunk = [0_u8; 8192];
    let mut end = super::http::ReplyEnd::default();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "no complete reply in time",
            ));
        }
        stream.set_read_timeout(Some(left))?;
        let n = match stream.read(&mut chunk) {
            Ok(0) => return Ok(raw),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if raw.len().saturating_add(n) > MAX_REPLY {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("the reply has more than {MAX_REPLY} bytes"),
            ));
        }
        raw.extend_from_slice(chunk.get(..n).unwrap_or_default());
        // A server that keeps the connection open after a whole reply
        // does not hold the read until the deadline.
        if end.is_complete(&raw) {
            return Ok(raw);
        }
    }
}

/// The advisor of `settings`, or `None` when the settings name no server.
///
/// # Errors
/// Returns `AdvisorError::Key` when the key file cannot be read.
pub(crate) fn from_settings(
    settings: &pent_settings::AdvisorSettings,
) -> Result<Option<ServerAdvisor>, AdvisorError> {
    let Some(server) = settings.server.clone() else {
        return Ok(None);
    };
    let key = settings
        .api_key_path()
        .map(|path: PathBuf| ApiKey::read(&path))
        .transpose()?;
    Ok(Some(ServerAdvisor::new(
        server,
        settings.model.clone(),
        key,
    )))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests;
