//! The reader of an HTTP/1 reply from the server of the advisor of pentd
//! (`docs/design/pent.md`, section 8.1).
//!
//! The module needs only `thiserror`, so the fuzz target `advisor_reply`
//! (`crates/pent/fuzz`) includes this file as it is.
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
enum Framing {
    /// `Transfer-Encoding: chunked`: at the last chunk.
    Chunked,
    /// `Content-Length`: after this many bytes.
    Length(usize),
    /// Neither: at the end of the connection.
    Close,
}

/// The status, the framing and the bytes after the headers of `raw`.
fn head(raw: &[u8]) -> Result<(u16, Framing, &[u8]), HttpReplyError> {
    let end = find(raw, b"\r\n\r\n").ok_or(HttpReplyError::NoHeaderEnd)?;
    let head = std::str::from_utf8(raw.get(..end).unwrap_or_default())
        .map_err(|_| HttpReplyError::HeaderNotUtf8)?;
    let body = raw.get(end.saturating_add(4)..).unwrap_or_default();
    let mut lines = head.split("\r\n");
    let mut parts = lines.next().unwrap_or_default().splitn(3, ' ');
    let status = match (parts.next(), parts.next()) {
        (Some(version), Some(code)) if version.starts_with("HTTP/1.") && code.len() == 3 => {
            code.parse::<u16>().map_err(|_| HttpReplyError::NotHttp1)?
        }
        _ => return Err(HttpReplyError::NotHttp1),
    };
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
    let framing = match (chunked, length) {
        (true, _) => Framing::Chunked,
        (false, Some(n)) => Framing::Length(n),
        (false, None) => Framing::Close,
    };
    Ok((status, framing, body))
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

/// Return true if `raw` holds a whole reply whose body ends by its own
/// framing (`Content-Length` or the last chunk), or headers that cannot be
/// read: the reader can stop, also when the server keeps the connection
/// open. A reply with neither framing ends only at the end of the
/// connection.
pub(crate) fn is_complete(raw: &[u8]) -> bool {
    match head(raw) {
        // A bad chunk and a chunk that did not come yet look the same: the
        // reader waits, at most until its deadline.
        Ok((_, Framing::Chunked, body)) => dechunk(body).is_ok(),
        Ok((_, Framing::Length(n), body)) => body.len() >= n,
        Ok((_, Framing::Close, _)) => false,
        Err(HttpReplyError::NoHeaderEnd) => false,
        Err(_) => true,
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
        // Headers that cannot be read end the read at once.
        assert!(is_complete(b"hello\r\n\r\n"));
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
