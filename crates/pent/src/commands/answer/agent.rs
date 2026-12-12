//! The commands of the agent inside the sandbox of `pent run`: `pent deny`,
//! `pent justify` and `pent denials` through `run.sock`, and the mark file of
//! `pent denials --new`.

use pent_rules::{
    safe, AgentDenial, AgentReason, AgentReply, AgentRequest, Decision, Justify, QuestionId,
};

use super::{time_text, why_text};
use crate::cli::{AnswerArgs, JustifyArgs};
use crate::error::CliError;
use crate::ui;

/// The deny of the agent, inside the sandbox: for this run and for the
/// exact target only.
pub(super) async fn agent_deny(
    socket: &std::path::Path,
    args: &AnswerArgs,
    id: QuestionId,
    decision: Decision,
) -> Result<(), CliError> {
    if decision == Decision::Allow {
        return Err(CliError::Other(
            "inside the sandbox of pent run, the agent cannot allow; the human answers in \
             pent monitor"
                .to_string(),
        ));
    }
    if args.width != 0 || args.remember {
        return Err(CliError::Other(
            "inside the sandbox of pent run, a deny holds for this run and for the exact \
             target; --width and --remember are not possible"
                .to_string(),
        ));
    }
    agent_done(
        socket,
        &AgentRequest::Deny(id),
        &format!("question {id}: deny (this run)"),
    )
    .await
}

/// `pent justify ID REASON`: send a question up to the human, inside the
/// sandbox.
pub(crate) async fn justify(args: &JustifyArgs) -> Result<(), CliError> {
    let Some(socket) = crate::agent::agent_socket() else {
        return Err(CliError::Other(
            "pent justify works only inside the sandbox of pent run".to_string(),
        ));
    };
    let id: QuestionId = args.id.parse()?;
    let reason =
        AgentReason::try_from(args.reason.clone()).map_err(|e| CliError::Other(e.to_string()))?;
    agent_done(
        &socket,
        &AgentRequest::Justify(Justify { id, reason }),
        &format!("question {id}: sent to the human"),
    )
    .await
}

/// Send one request that ends with `Done` or `Failed`.
async fn agent_done(
    socket: &std::path::Path,
    request: &AgentRequest,
    done: &str,
) -> Result<(), CliError> {
    for reply in crate::agent::call(socket, request).await? {
        match reply {
            AgentReply::Done => {
                ui::ok(done);
                return Ok(());
            }
            AgentReply::Failed(failure) => return Err(CliError::Other(failure.to_string())),
            AgentReply::Denial(_) | AgentReply::End { .. } | AgentReply::NewEnd { .. } => {}
        }
    }
    Err(CliError::Other("run.sock gave no result".to_string()))
}

/// `pent denials` inside the sandbox: the refusals of this run.
pub(super) async fn agent_denials(socket: &std::path::Path) -> Result<(), CliError> {
    let mut any = false;
    for reply in crate::agent::call(socket, &AgentRequest::Denials).await? {
        match reply {
            AgentReply::Denial(denial) => {
                any = true;
                println!("{}", agent_denial_text(&denial));
            }
            AgentReply::End { dropped } if dropped > 0 => {
                ui::warn(format!("{dropped} older refusals are not in the list"));
            }
            AgentReply::End { .. }
            | AgentReply::NewEnd { .. }
            | AgentReply::Done
            | AgentReply::Failed(_) => {}
        }
    }
    if !any {
        ui::status("denials", "none");
    }
    Ok(())
}

/// The longest content of a mark file that `pent denials --new` reads.
const MAX_MARK_LEN: u64 = 64;

/// How long `pent denials --new` waits for the lock of the mark file.
pub(super) const MARK_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// `pent denials --new MARK_FILE` inside the sandbox: only the refusals at
/// or after the mark in the file. A new or empty file gives each refusal
/// of the list. With no new refusal it prints nothing, so a hook after each
/// tool call adds no line.
///
/// The command holds a lock on the file from the read of the mark to the
/// write of the new mark, so two calls at the same time do not show the
/// same lines and do not move the mark back. It opens no link.
pub(super) async fn agent_new_denials(
    socket: &std::path::Path,
    file: &std::path::Path,
) -> Result<(), CliError> {
    let mut marks = open_mark_file(file)?;
    lock_mark_file(&marks, file).await?;
    let mark = read_mark(&mut marks, file);
    let replies = crate::agent::call(socket, &AgentRequest::NewDenials(mark)).await?;
    report_new(&mut std::io::stdout().lock(), replies, &mut marks)
    // The lock goes when `marks` closes.
}

/// Open or make the mark file, with the mode 0600. A link or a file that
/// is not a regular file is an error.
pub(super) fn open_mark_file(file: &std::path::Path) -> Result<std::fs::File, CliError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let marks = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(file)
        .map_err(|e| mark_error(file, &e))?;
    if !marks.metadata()?.is_file() {
        return Err(mark_error(file, &"not a regular file"));
    }
    Ok(marks)
}

/// Take the lock of the mark file. Another call that holds it longer than
/// [`MARK_LOCK_WAIT`] makes this call fail.
pub(super) async fn lock_mark_file(
    marks: &std::fs::File,
    file: &std::path::Path,
) -> Result<(), CliError> {
    let start = std::time::Instant::now();
    loop {
        match marks.try_lock() {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::WouldBlock) if start.elapsed() < MARK_LOCK_WAIT => {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(mark_error(file, &"another call holds its lock"));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(mark_error(file, &e)),
        }
    }
}

fn mark_error(file: &std::path::Path, e: &dyn std::fmt::Display) -> CliError {
    CliError::Other(format!(
        "the mark file {}: {e}",
        safe(&file.display().to_string())
    ))
}

/// The mark in the file. An empty file has no mark. Text that is no mark
/// also gives no mark, with a warning: the reply then shows old refusals
/// again, but it loses none.
pub(super) fn read_mark(
    marks: &mut std::fs::File,
    file: &std::path::Path,
) -> Option<pent_rules::Mark> {
    use std::io::Read as _;
    let mut text = String::new();
    if let Err(e) = marks.take(MAX_MARK_LEN).read_to_string(&mut text) {
        ui::warn(format!(
            "{}: each refusal of the run shows",
            mark_error(file, &e)
        ));
        return None;
    }
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    match text.parse() {
        Ok(mark) => Some(mark),
        Err(e) => {
            ui::warn(format!(
                "{}: each refusal of the run shows",
                mark_error(file, &e)
            ));
            None
        }
    }
}

/// Write the refusals of the replies to `out`, then the new mark into
/// `marks`. The mark changes only after all lines are written, so a reader
/// that stops early gets the same lines on the next call.
pub(super) fn report_new(
    out: &mut impl std::io::Write,
    replies: Vec<AgentReply>,
    marks: &mut std::fs::File,
) -> Result<(), CliError> {
    use std::io::{Seek as _, Write as _};
    let mut next = None;
    for reply in replies {
        match reply {
            AgentReply::Denial(denial) => writeln!(out, "{}", agent_denial_text(&denial))?,
            AgentReply::NewEnd { mark, lost } => {
                if lost {
                    ui::warn(
                        "some new refusals left the list before this call: \
                         pent denials shows the count",
                    );
                }
                next = Some(mark);
            }
            AgentReply::Failed(failure) => return Err(CliError::Other(failure.to_string())),
            AgentReply::End { .. } | AgentReply::Done => {}
        }
    }
    out.flush()?;
    let Some(next) = next else {
        return Err(CliError::Other("run.sock gave no mark".to_string()));
    };
    marks.set_len(0)?;
    marks.rewind()?;
    writeln!(marks, "{next}")?;
    Ok(())
}

/// The text of one refusal of the run, on one line.
fn agent_denial_text(denial: &AgentDenial) -> String {
    let count = if denial.count > 1 {
        format!(", {} times", denial.count)
    } else {
        String::new()
    };
    format!(
        "  {}  {}  by {}  ({}{count})",
        time_text(denial.last),
        safe(&denial.request.to_string()),
        safe(&denial.program),
        why_text(denial.decided_by),
    )
}
