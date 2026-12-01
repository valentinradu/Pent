//! The reader of an HTTP/1 reply from the server of the advisor of pentd
//! (`docs/design/pent.md`, section 8.1).
//!
//! The module needs only `thiserror`, so the fuzz target `advisor_reply`
//! (`fuzz/` at the root of the repository) includes this file as it is.
//!
//! Another process of the user can serve the port of the advisor, so each
//! byte of the reply is untrusted. The reader takes the whole reply of a
//! connection that the server closes (`Connection: close`), and gives the
//! status and the body: the body ends at `Content-Length`, at the end of a
//! `Transfer-Encoding: chunked` body, or at the end of the bytes.

use thiserror::Error;

/// A reply that the reader cannot read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub(crate) enum HttpReplyError {
    /// The headers have no end (`\r\n\r\n`).
    #[error("no end of the headers")]
    NoHeaderEnd,
    /// The headers are not UTF-8.
    #[error("the headers are not UTF-8")]
    HeaderNotUtf8,
    /// The first line is not `HTTP/1.x CODE ...`.
    #[error("not an HTTP/1 reply")]
    NotHttp1,
    /// `Content-Length` is not a number.
    #[error("a bad Content-Length")]
    BadLength,
    /// The body is shorter than its `Content-Length`.
    #[error("the body is shorter than its length")]
    ShortBody,
    /// A chunk of a `chunked` body has a bad size or a bad end.
    #[error("a bad chunk")]
    BadChunk,
}

/// The status and the body of an HTTP/1 reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HttpReply {
    /// The status code.
    pub(crate) status: u16,
    /// The body, with a `chunked` body put back together.
    pub(crate) body: Vec<u8>,
}

/// How the body of a reply ends.
#[derive(Debug, Clone, Copy)]
enum Framing {
    /// `Transfer-Encoding: chunked`: at the last chunk.
    Chunked,
    /// `Content-Length`: after this many bytes.
    Length(usize),
    /// Neither: at the end of the connection.
    Close,
}

/// The status, the framing and the bytes after the headers of `raw`.
fn head(mut raw: &[u8]) -> Result<(u16, Framing, &[u8]), HttpReplyError> {
    // An interim reply (`100 Continue`, `103 Early Hints`) comes before the
    // final one, with no body: skip it. A loop, not a recursion, so a
    // server that sends many of them cannot use up the stack.
    loop {
        let (status, head, next) = one_head(raw)?;
        let rest = raw.get(next..).unwrap_or_default();
        if is_interim(status) {
            raw = rest;
            continue;
        }
        return Ok((status, framing_of(head)?, rest));
    }
}

/// The first head of `raw`: its status, its text and the offset of the
/// bytes after it.
fn one_head(raw: &[u8]) -> Result<(u16, &str, usize), HttpReplyError> {
    let end = find(raw, b"\r\n\r\n").ok_or(HttpReplyError::NoHeaderEnd)?;
    let head = std::str::from_utf8(raw.get(..end).unwrap_or_default())
        .map_err(|_| HttpReplyError::HeaderNotUtf8)?;
    let mut parts = head.split("\r\n").next().unwrap_or_default().splitn(3, ' ');
    let status = match (parts.next(), parts.next()) {
        (Some(version), Some(code)) if version.starts_with("HTTP/1.") && code.len() == 3 => {
            code.parse::<u16>().map_err(|_| HttpReplyError::NotHttp1)?
        }
        _ => return Err(HttpReplyError::NotHttp1),
    };
    Ok((status, head, end.saturating_add(4)))
}

/// Return true for the status of an interim reply. `101` switches the
/// protocol and is a final reply.
fn is_interim(status: u16) -> bool {
    (100..200).contains(&status) && status != 101
}

/// The framing of the body of the final reply with the head `head`.
fn framing_of(head: &str) -> Result<Framing, HttpReplyError> {
    let mut lines = head.split("\r\n");
    lines.next();
    let mut chunked = false;
    let mut length: Option<usize> = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = value.to_ascii_lowercase().contains("chunked");
        } else if name.eq_ignore_ascii_case("content-length") {
            length = Some(value.parse().map_err(|_| HttpReplyError::BadLength)?);
        }
    }
    Ok(match (chunked, length) {
        (true, _) => Framing::Chunked,
        (false, Some(n)) => Framing::Length(n),
        (false, None) => Framing::Close,
    })
}

/// Read the whole reply `raw`.
///
/// # Errors
/// Returns an [`HttpReplyError`] when `raw` is not a complete HTTP/1 reply.
pub(crate) fn parse_reply(raw: &[u8]) -> Result<HttpReply, HttpReplyError> {
    let (status, framing, body) = head(raw)?;
    let body = match framing {
        Framing::Chunked => dechunk(body)?,
        Framing::Length(n) => body.get(..n).ok_or(HttpReplyError::ShortBody)?.to_vec(),
        Framing::Close => body.to_vec(),
    };
    Ok(HttpReply { status, body })
}

/// The end of a reply that arrives in parts. Each call of
/// [`ReplyEnd::is_complete`] reads only the bytes that came since the last
/// call, so a reply of `n` bytes costs `O(n)`, not `O(n²)`.
#[derive(Debug, Default)]
pub(crate) struct ReplyEnd {
    /// The headers end at no place before this offset (less three bytes).
    scanned: usize,
    /// The offset of the next head: each interim reply before it is read
    /// one time only.
    head_start: usize,
    /// The framing and the offset of the body, once the headers ended.
    body: Option<(Framing, usize)>,
    /// For a chunked body: the offset of the next chunk header.
    chunk: usize,
}

impl ReplyEnd {
    /// Return true if `raw` (the bytes so far, a longer buffer at each call)
    /// holds a whole reply whose body ends by its own framing
    /// (`Content-Length` or the last chunk), or headers or a chunk that
    /// cannot be read: the reader can stop, also when the server keeps the
    /// connection open, and [`parse_reply`] gives the result or the error.
    /// A reply with neither framing ends only at the end of the connection.
    pub(crate) fn is_complete(&mut self, raw: &[u8]) -> bool {
        while self.body.is_none() {
            let from = self.scanned.saturating_sub(3).max(self.head_start);
            if raw.get(from..).and_then(|r| find(r, b"\r\n\r\n")).is_none() {
                self.scanned = raw.len();
                return false;
            }
            let rest = raw.get(self.head_start..).unwrap_or_default();
            let Ok((status, head, next)) = one_head(rest) else {
                return true;
            };
            let next = self.head_start.saturating_add(next);
            if is_interim(status) {
                self.head_start = next;
                continue;
            }
            let Ok(framing) = framing_of(head) else {
                return true;
            };
            self.body = Some((framing, next));
            self.chunk = next;
        }
        match self.body {
            Some((Framing::Length(n), start)) => raw.len() >= start.saturating_add(n),
            Some((Framing::Chunked, _)) => self.chunks_end(raw),
            Some((Framing::Close, _)) | None => false,
        }
    }

    /// Walk the chunks from the last place: true after the last chunk and
    /// its trailers, or at a chunk header that cannot be read.
    fn chunks_end(&mut self, raw: &[u8]) -> bool {
        loop {
            let rest = raw.get(self.chunk..).unwrap_or_default();
            let Some(eol) = find(rest, b"\r\n") else {
                return false;
            };
            let size = std::str::from_utf8(rest.get(..eol).unwrap_or_default())
                .ok()
                .and_then(|line| {
                    usize::from_str_radix(line.split(';').next().unwrap_or_default().trim(), 16)
                        .ok()
                });
            let Some(size) = size else {
                return true;
            };
            if size == 0 {
                // The last chunk, then the trailers up to an empty line.
                let after = rest.get(eol.saturating_add(2)..).unwrap_or_default();
                return after.starts_with(b"\r\n") || find(after, b"\r\n\r\n").is_some();
            }
            let Some(need) = eol
                .checked_add(2)
                .and_then(|n| n.checked_add(size))
                .and_then(|n| n.checked_add(2))
            else {
                return true;
            };
            if rest.len() < need {
                return false;
            }
            self.chunk = self.chunk.saturating_add(need);
        }
    }
}

/// The body of `Transfer-Encoding: chunked`.
fn dechunk(mut rest: &[u8]) -> Result<Vec<u8>, HttpReplyError> {
    let mut out = Vec::new();
    loop {
        let end = find(rest, b"\r\n").ok_or(HttpReplyError::BadChunk)?;
        let line = std::str::from_utf8(rest.get(..end).unwrap_or_default())
            .map_err(|_| HttpReplyError::BadChunk)?;
        let size = line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size, 16).map_err(|_| HttpReplyError::BadChunk)?;
        rest = rest.get(end.saturating_add(2)..).unwrap_or_default();
        if size == 0 {
            return Ok(out);
        }
        let data_end = size.checked_add(2).ok_or(HttpReplyError::BadChunk)?;
        match (rest.get(..size), rest.get(size..data_end)) {
            (Some(data), Some(b"\r\n")) => out.extend_from_slice(data),
            _ => return Err(HttpReplyError::BadChunk),
        }
        rest = rest.get(data_end..).unwrap_or_default();
    }
}

/// The place of `needle` in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reply_ends_at_its_length_or_its_last_chunk() {
        assert_eq!(
            parse_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}xx"),
            Ok(HttpReply {
                status: 200,
                body: b"{}".to_vec()
            })
        );
        assert_eq!(
            parse_reply(b"HTTP/1.0 401 No\r\n\r\nall of it"),
            Ok(HttpReply {
                status: 401,
                body: b"all of it".to_vec()
            })
        );
        assert_eq!(
            parse_reply(
                b"HTTP/1.1 200 OK\r\ntransfer-encoding: Chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n"
            ),
            Ok(HttpReply {
                status: 200,
                body: b"abcde".to_vec()
            })
        );
    }

    #[test]
    fn a_reply_is_complete_at_its_length_or_its_last_chunk() {
        let is_complete = |raw: &[u8]| ReplyEnd::default().is_complete(raw);
        assert!(!is_complete(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"));
        assert!(!is_complete(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{"
        ));
        assert!(is_complete(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"
        ));
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n";
        assert!(!is_complete(chunked));
        let mut whole = chunked.to_vec();
        whole.extend_from_slice(b"0\r\n\r\n");
        assert!(is_complete(&whole));
        // No framing: only the end of the connection ends the body.
        assert!(!is_complete(b"HTTP/1.1 200 OK\r\n\r\n{}"));
        // Headers or a chunk that cannot be read end the read at once.
        assert!(is_complete(b"hello\r\n\r\n"));
        assert!(is_complete(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"
        ));
    }

    /// A reply that arrives in parts, also one byte at a time, ends at the
    /// same byte as the whole reply; each call reads only the new bytes.
    #[test]
    fn a_reply_in_parts_ends_at_its_last_byte() {
        let mut raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for _ in 0..200 {
            raw.extend_from_slice(b"10\r\n0123456789abcdef\r\n");
        }
        raw.extend_from_slice(b"0\r\n\r\n");
        let length = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc".to_vec();
        for reply in [&raw, &length] {
            for step in [1, 7, 8192] {
                let mut end = ReplyEnd::default();
                let mut done_at = None;
                let mut at = 0;
                while at < reply.len() {
                    at = (at + step).min(reply.len());
                    if end.is_complete(&reply[..at]) {
                        done_at = Some(at);
                        break;
                    }
                }
                assert_eq!(done_at, Some(reply.len()), "step {step}");
            }
        }
    }

    /// An interim reply comes before the final one: the parser and the end
    /// of the read skip it, also many of them, with no recursion.
    #[test]
    fn an_interim_reply_is_skipped() {
        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(
            parse_reply(raw),
            Ok(HttpReply {
                status: 200,
                body: b"{}".to_vec()
            })
        );
        let mut end = ReplyEnd::default();
        assert!(!end.is_complete(b"HTTP/1.1 100 Continue\r\n\r\n"));
        assert!(end.is_complete(raw));
        let mut many = b"HTTP/1.1 103 Early Hints\r\n\r\n".repeat(50_000);
        many.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        assert_eq!(parse_reply(&many).map(|r| r.status), Ok(200));
        // In small reads, each interim reply is read one time. A parse of
        // each earlier reply at each read is quadratic here, and much
        // slower than the limit.
        let started = std::time::Instant::now();
        let mut end = ReplyEnd::default();
        let complete: Vec<bool> = many
            .chunks(7)
            .scan(0, |len, chunk| {
                *len += chunk.len();
                Some(end.is_complete(&many[..*len]))
            })
            .collect();
        assert_eq!(complete.iter().filter(|c| **c).count(), 1);
        assert_eq!(complete.last(), Some(&true));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        // A 1xx reply with a body is no final reply, so the fuzz target
        // `advisor_reply` builds only the statuses 200 to 999.
        assert_eq!(
            parse_reply(b"HTTP/1.1 100 X\r\nContent-Length: 3\r\n\r\nabc"),
            Err(HttpReplyError::NoHeaderEnd)
        );
        for status in [200, 999] {
            let raw = format!("HTTP/1.1 {status} X\r\nContent-Length: 3\r\n\r\nabc");
            assert_eq!(
                parse_reply(raw.as_bytes()),
                Ok(HttpReply {
                    status,
                    body: b"abc".to_vec()
                })
            );
        }
        // `101` is a final reply.
        assert_eq!(
            parse_reply(b"HTTP/1.1 101 Switching\r\n\r\n").map(|r| r.status),
            Ok(101)
        );
    }

    #[test]
    fn a_bad_reply_is_an_error() {
        for (raw, want) in [
            (&b"HTTP/1.1 200 OK"[..], HttpReplyError::NoHeaderEnd),
            (b"hello\r\n\r\n", HttpReplyError::NotHttp1),
            (b"HTTP/2 200 OK\r\n\r\n", HttpReplyError::NotHttp1),
            (b"HTTP/1.1 2000 OK\r\n\r\n", HttpReplyError::NotHttp1),
            (b"HTTP/1.1 \xff\r\n\r\n", HttpReplyError::HeaderNotUtf8),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n",
                HttpReplyError::BadLength,
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n{}",
                HttpReplyError::ShortBody,
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
                HttpReplyError::BadChunk,
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcd\r\n0\r\n\r\n",
                HttpReplyError::BadChunk,
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n",
                HttpReplyError::BadChunk,
            ),
        ] {
            assert_eq!(
                parse_reply(raw),
                Err(want),
                "{}",
                String::from_utf8_lossy(raw)
            );
        }
    }
}
