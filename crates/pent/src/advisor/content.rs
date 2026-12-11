//! The content that the advisor reads for a question: the start of a
//! normal file, or the names in a normal directory. The advisor sums it up
//! for the human in a few words.
//!
//! - **Only the normal class.** A sensitive file (a key, a token, a shell
//!   start file) and a file of pent give no content: the model sees no
//!   secret.
//! - **The real path only.** pentd opens the file with `O_NOFOLLOW`, and
//!   the path of the open descriptor must be the path of the question.
//!   Thus a link in the path, to a secret, gives no content.
//! - **No open of a FIFO or a device.** pentd names the path with
//!   `O_PATH` and checks its kind first; only a regular file gets an open
//!   for a read (with `O_NONBLOCK`), through the checked descriptor.
//! - **A limit.** At most [`super::advice::MAX_CONTENT`] bytes of a file,
//!   and [`MAX_NAMES`] names of a directory. A file with a NUL byte is
//!   binary: the advisor gets only its size.
//!
//! The server of the advisor is on loopback (`AD-1`), so the content does
//! not leave the machine. The program can have written the file, so the
//! content is untrusted text in the prompt.

use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use pent_rules::{Class, FileKind, Request};

use super::advice::MAX_CONTENT;

/// The most names of a directory that the advisor gets.
pub(crate) const MAX_NAMES: usize = 40;

/// The content of the access `request` of the class `class` for the
/// advisor, or `None`.
pub(crate) fn content_of(request: &Request, class: Class) -> Option<String> {
    if class != Class::Normal {
        return None;
    }
    let Request::File { kind, path } = request else {
        return None;
    };
    let path = path.as_path();
    match kind {
        FileKind::List => names_of(path),
        FileKind::Read | FileKind::Write | FileKind::Exec => start_of(path),
    }
}

/// Return true if the open descriptor `file` has the path `path`: no link
/// in the path took the open elsewhere.
fn same_path(file: &std::fs::File, path: &Path) -> bool {
    use std::os::fd::AsRawFd as _;
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).is_ok_and(|real| real == path)
}

/// An `O_PATH` descriptor of `path`, with no link at its end. An `O_PATH`
/// open reads nothing and opens no FIFO or device: it only names the file.
fn pin(path: &Path) -> Option<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)
        .ok()
}

/// The start of the regular file `path`, or its size when it is binary.
/// The check of the kind comes before an open for a read, so a FIFO or a
/// device that the program named never gets an open of pentd.
fn start_of(path: &Path) -> Option<String> {
    use std::os::fd::AsRawFd as _;
    let pinned = pin(path)?;
    let meta = pinned.metadata().ok()?;
    if !meta.is_file() || !same_path(&pinned, path) {
        return None;
    }
    // The read opens the checked file itself, not the path again.
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
        .ok()?;
    let mut buf = Vec::new();
    let limit = u64::try_from(MAX_CONTENT).unwrap_or(u64::MAX);
    (&mut file).take(limit).read_to_end(&mut buf).ok()?;
    if buf.contains(&0) {
        return Some(format!("a binary file of {} bytes", meta.len()));
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    if meta.len() > limit {
        // The size comes first: the prompt cuts the content at its limit,
        // and a cut takes only the end of the text.
        Some(format!("({} bytes in all; the start:) {text}…", meta.len()))
    } else {
        Some(text)
    }
}

/// The names in the directory `path`, sorted, at most [`MAX_NAMES`].
fn names_of(path: &Path) -> Option<String> {
    let dir = pin(path)?;
    if !dir.metadata().ok()?.is_dir() || !same_path(&dir, path) {
        return None;
    }
    names_in(&dir)
}

/// The names in the open directory `dir`, sorted, at most [`MAX_NAMES`].
/// The list reads the directory of the descriptor that [`same_path`]
/// checked, not the path again: a link that the program puts in its place
/// after the check changes nothing.
fn names_in(dir: &std::fs::File) -> Option<String> {
    use std::os::fd::AsRawFd as _;
    // `/proc/self/fd/N` leads to the open directory itself, not to a name.
    let mut names: Vec<String> = std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort_unstable();
    let all = names.len();
    names.truncate(MAX_NAMES);
    let mut text = format!("{all} names: {}", names.join(", "));
    if all > MAX_NAMES {
        text.push_str(", …");
    }
    Some(text)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests;
