//! The editor of the user for the file of a request: `space` in
//! `pent monitor`. The monitor gives the terminal to the editor, and it
//! takes the terminal back when the editor ends.
//!
//! The editor runs outside the sandbox, with the rights of the user. The
//! file can hold text that the program wrote, so a vi, vim or nvim opens it
//! read-only, and vim and nvim with no modelines. The path goes to the
//! editor as one argument, with no shell.

use std::path::Path;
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

/// The command that opens `path` with the editor `words`.
fn command_for(words: &[String], path: &Path) -> Option<Command> {
    let (program, args) = words.split_first()?;
    let mut command = Command::new(program);
    command.args(args);
    let name = Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if matches!(name, "vi" | "vim" | "nvim" | "view") {
        command.arg("-R");
    }
    if matches!(name, "vim" | "nvim") {
        command.args(["--cmd", "set nomodeline"]);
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
/// it waits), or the editor did not start or failed.
pub(crate) async fn open(path: &Path) -> Result<(), OpenError> {
    if std::fs::symlink_metadata(path).is_err() {
        return Err(format!(
            "{} does not exist yet",
            pent_rules::safe(&path.to_string_lossy())
        ));
    }
    let words = editor_words(std::env::var("VISUAL").ok(), std::env::var("EDITOR").ok());
    let Some(command) = command_for(&words, path) else {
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
