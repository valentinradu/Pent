//! The reply of the server of the advisor.
//!
//! pentd reads each reply of the llama.cpp server with `parse_reply`, and
//! another process of the user can serve that port. The reader must not
//! panic on any bytes, and its body is never longer than the reply. A reply
//! that the target builds, with `Content-Length` or with chunks of any
//! size, must read back to its status and its body.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

// The reader is private to the binary of pent; it needs only `thiserror`,
// so the target includes its file as it is.
#[path = "../../crates/pent/src/advisor/http.rs"]
#[allow(dead_code)] // `ReplyEnd` has its own unit tests in pent
mod http;

use http::{parse_reply, HttpReply};

#[derive(Debug, Arbitrary)]
struct Built {
    status: u16,
    body: Vec<u8>,
    /// The sizes of the chunks; `None` gives `Content-Length`.
    chunks: Option<Vec<u8>>,
    /// Bytes after the end of the body, which the reader must drop.
    tail: Vec<u8>,
}

#[derive(Debug, Arbitrary)]
enum Input {
    Raw(Vec<u8>),
    Built(Built),
}

fuzz_target!(|input: Input| {
    match input {
        Input::Raw(raw) => {
            if let Ok(reply) = parse_reply(&raw) {
                assert!(reply.body.len() <= raw.len(), "the body is longer than the reply");
                assert!(reply.status <= 999, "the status {} has more than 3 digits", reply.status);
            }
        }
        Input::Built(built) => {
            // A final reply: the reader skips each 1xx reply except 101 as
            // an interim reply, so a built 1xx reply with a body does not
            // read back.
            let status = 200 + built.status % 800;
            let mut raw = format!("HTTP/1.1 {status} X\r\n").into_bytes();
            match &built.chunks {
                None => {
                    raw.extend_from_slice(
                        format!("Content-Length: {}\r\n\r\n", built.body.len()).as_bytes(),
                    );
                    raw.extend_from_slice(&built.body);
                    raw.extend_from_slice(&built.tail);
                }
                Some(sizes) => {
                    raw.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
                    let mut rest = &built.body[..];
                    let mut sizes = sizes.iter().cycle();
                    while !rest.is_empty() {
                        let size = usize::from(*sizes.next().unwrap_or(&1)).max(1).min(rest.len());
                        let (chunk, after) = rest.split_at(size);
                        raw.extend_from_slice(format!("{size:x}\r\n").as_bytes());
                        raw.extend_from_slice(chunk);
                        raw.extend_from_slice(b"\r\n");
                        rest = after;
                    }
                    raw.extend_from_slice(b"0\r\n\r\n");
                    raw.extend_from_slice(&built.tail);
                }
            }
            assert_eq!(
                parse_reply(&raw),
                Ok(HttpReply {
                    status,
                    body: built.body,
                }),
                "{:?}",
                String::from_utf8_lossy(&raw)
            );
        }
    }
});
