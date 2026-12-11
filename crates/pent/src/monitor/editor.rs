//! The editor of the user for the file of a request: `space` in
//! `pent monitor`. The monitor gives the terminal to the editor, and it
//! takes the terminal back when the editor ends.
//!
//! The editor runs outside the sandbox, with the rights of the user. The
//! file can hold text that the program wrote, so a vi opens it read-only,
//! and a vim or a neovim (also under the name `vi` or `view`) with no
//! modelines. The path goes to the
//! editor as one argument, with no shell.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The editor command: `$VISUAL`, then `$EDITOR`, then `vi`. The value can
/// hold arguments, split at white space.
fn editor_words(visual: Option<String>, editor: Option<String>) -> Vec<String> {
    let words = |text: String| {
        text.split_whitespace()
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    [visual, editor]
        .into_iter()
        .flatten()
        .map(words)
        .find(|w| !w.is_empty())
        .unwrap_or_else(|| vec!["vi".to_string()])
}

/// The most bytes of an editor file that [`vi_is_vim`] reads.
const MAX_EDITOR_SCAN: u64 = 64 * 1024 * 1024;

/// The file of the program `program`: the path itself when it holds a
/// `/`, else the first file of that name in `$PATH`.
fn program_file(program: &str) -> Option<PathBuf> {
    if program.contains('/') {
        return Some(PathBuf::from(program));
    }
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(program))
            .find(|file| file.is_file())
    })
}

/// Return true if the program `program`, with the name `vi` or `view`,
/// is a vim or a neovim. Such a name is often a link to vim, or vim
/// itself under another name (vim-minimal, vim.tiny), so the name alone
/// does not tell. The check reads the real file, and does not run it: the
/// name of the file at the end of the links, then the text that each vim
/// holds.
fn vi_is_vim(program: &str) -> bool {
    let Some(file) = program_file(program).and_then(|f| f.canonicalize().ok()) else {
        return false;
    };
    if file
        .file_name()
        .is_some_and(|name| name.to_string_lossy().contains("vim"))
    {
        return true;
    }
    std::fs::File::open(&file)
        .is_ok_and(|f| holds(f.take(MAX_EDITOR_SCAN), b"Vi IMproved"))
}

/// Return true if `reader` holds the bytes `mark`. The read goes in
/// pieces of 64 KiB, so a large file needs no large buffer.
fn holds(mut reader: impl Read, mark: &[u8]) -> bool {
    let keep = mark.len().saturating_sub(1);
    let mut window: Vec<u8> = Vec::new();
    let mut piece = vec![0u8; 64 * 1024];
    loop {
        let read = match reader.read(&mut piece) {
            Ok(0) | Err(_) => return false,
            Ok(read) => read,
        };
        window.extend_from_slice(piece.get(..read).unwrap_or_default());
        if window.windows(mark.len()).any(|w| w == mark) {
            return true;
        }
        // Keep the end of the window: the mark can cross two pieces.
        let cut = window.len().saturating_sub(keep);
        window.drain(..cut);
    }
}

/// The kind of an editor, for its arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditorKind {
    /// A vim or a neovim: read-only, with no modelines.
    Vim,
    /// Another vi (nvi, busybox): read-only.
    Vi,
    /// Another editor: no added argument.
    Other,
}

/// The kind of the editor `program`: a name with `vim` (vim, nvim, gvim,
/// vimdiff) is a vim; a `vi` or a `view` is a vim when its file is one.
fn editor_kind(program: &str) -> EditorKind {
    let name = Path::new(program)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if name.contains("vim") {
        EditorKind::Vim
    } else if matches!(name.as_str(), "vi" | "view") {
        if vi_is_vim(program) {
            EditorKind::Vim
        } else {
            EditorKind::Vi
        }
    } else {
        EditorKind::Other
    }
}

/// The command that opens `path` with the editor `words` of the kind
/// `kind`.
fn command_for(words: &[String], kind: EditorKind, path: &Path) -> Option<Command> {
    let (program, args) = words.split_first()?;
    let mut command = Command::new(program);
    command.args(args);
    if kind != EditorKind::Other {
        command.arg("-R");
    }
    if kind == EditorKind::Vim {
        // The vimrc runs after `--cmd` and can set `modeline` again; the
        // autocommand runs later, when vim reads the file, so the file
        // never gets its modelines.
        command.args([
            "--cmd",
            "set nomodeline modelines=0",
            "--cmd",
            "autocmd BufReadPre * setlocal nomodeline | set modelines=0",
        ]);
    }
    command.arg(path);
    Some(command)
}

/// The error of an open, as text for the status line.
pub(crate) type OpenError = String;

/// Open `path` in the editor of the user, and wait until it ends. The
/// terminal must be in its normal mode.
///
/// # Errors
/// A text for the status line: the file is not there (a write that makes
/// it waits), it is not a regular file or a directory, or the editor did
/// not start or failed.
pub(crate) async fn open(path: &Path) -> Result<(), OpenError> {
    let shown = || pent_rules::safe(&path.to_string_lossy()).into_owned();
    if std::fs::symlink_metadata(path).is_err() {
        return Err(format!("{} does not exist yet", shown()));
    }
    // A FIFO or a device would hold the editor, and the monitor waits for
    // the editor.
    if !std::fs::metadata(path).is_ok_and(|m| m.is_file() || m.is_dir()) {
        return Err(format!("{} is not a regular file or a directory", shown()));
    }
    let words = editor_words(std::env::var("VISUAL").ok(), std::env::var("EDITOR").ok());
    // The check of the kind reads the file of the editor: it runs off the
    // task of the monitor.
    let kind = match words.first().cloned() {
        Some(program) => tokio::task::spawn_blocking(move || editor_kind(&program))
            .await
            .map_err(|e| format!("cannot check the editor: {e}"))?,
        None => EditorKind::Other,
    };
    let Some(command) = command_for(&words, kind, path) else {
        return Err("no editor".to_string());
    };
    let status = tokio::process::Command::from(command)
        .status()
        .await
        .map_err(|e| format!("cannot start {}: {e}", words.join(" ")))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{} ended with {status}", words.join(" ")))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests;
