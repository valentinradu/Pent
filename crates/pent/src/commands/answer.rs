//! `pent allow`, `pent deny`, `pent questions` and `pent denials`: the
//! clients of pentd for a script or a terminal.
//!
//! Inside the sandbox of `pent run` ([`crate::agent::AGENT_SOCK_VAR`] is
//! set), `pent denials`, `pent deny` and `pent skip` use `agent.sock`, and
//! `pent allow` fails: the agent cannot allow.
//!
//! Each command sends one request to pentd (see [`Call`]). The data goes to
//! stdout, and the status goes to stderr. Each text that a program chose (a
//! path, a name, a command) goes through [`safe`], so it cannot hold a
//! control character for the terminal.

use std::path::Path;

use pent_rules::{
    describe_place, format_date, safe, AgentDenial, AgentReason, AgentReply, AgentRequest, Answer,
    Ask, Class, DecidedBy, Decision, Denial, MenuIndex, Message, Question, QuestionId,
    RejectReason, Rejected, Request, Scope, SessionId, Skip, Source, Timestamp, Verdict,
};
use pent_settings::RuntimeDir;

use crate::cli::{AnswerArgs, DenialsArgs, QuestionsArgs, SkipArgs};
use crate::daemon::call::Call;
use crate::daemon::DaemonError;
use crate::error::CliError;
use crate::ui;

/// `pent allow ID` and `pent deny ID`: answer one question.
pub(crate) async fn answer(args: &AnswerArgs, decision: Decision) -> Result<(), CliError> {
    let id: QuestionId = args.id.parse()?;
    if let Some(socket) = crate::agent::agent_socket() {
        return agent_deny(&socket, args, id, decision).await;
    }
    let scope = match (args.remember, args.here) {
        (true, true) => Scope::RememberHere,
        (true, false) => Scope::Remember,
        (false, _) => Scope::Run,
    };
    let request = Message::Answer(Answer {
        id,
        decision,
        width: MenuIndex(args.width),
        scope,
        source: Source::Human,
    });
    let mut call = Call::send(&RuntimeDir::from_env(), &request).await?;
    // pentd sends `RuleNotKept` before the verdicts, and the verdict of the
    // question always comes. The verdicts of other questions that the
    // answer covers can come before it.
    let mut kept = true;
    loop {
        match call.next().await? {
            Message::Rejected(Rejected {
                id: Some(r),
                reason: RejectReason::RuleNotKept,
            }) if r == id => kept = false,
            Message::Rejected(Rejected { id: None, reason }) => {
                return Err(DaemonError::Rejected(reason).into())
            }
            Message::Rejected(Rejected {
                id: Some(r),
                reason,
            }) if r == id => return Err(DaemonError::Rejected(reason).into()),
            Message::Verdict(verdict) if verdict.id == id => {
                ui::ok(verdict_text(&verdict));
                if !kept {
                    ui::warn(RejectReason::RuleNotKept);
                }
                return Ok(());
            }
            _ => {}
        }
    }
}

/// The text of a verdict: `question 7: allow read /x/** (this run)`.
pub(crate) fn verdict_text(verdict: &Verdict) -> String {
    let scope = match verdict.scope {
        Scope::Run => "this run",
        Scope::Remember => "remembered",
        Scope::RememberHere => "remembered in the workspace of the run",
    };
    format!(
        "question {}: {} {} ({scope})",
        verdict.id,
        verdict.decision.name(),
        safe(&verdict.target.to_string()),
    )
}

/// `pent questions`: list the open questions. A question that the agent
/// skipped shows its reason as untrusted text; with `--json`, each skip is
/// one more line `{"skip":{...}}` after the questions, so a script cannot
/// take it for a question.
pub(crate) async fn questions(args: &QuestionsArgs) -> Result<(), CliError> {
    let mut call = Call::send(&RuntimeDir::from_env(), &Message::Questions).await?;
    let mut questions = Vec::new();
    let mut skips = Vec::new();
    let mut advices = Vec::new();
    loop {
        match call.next().await? {
            Message::Question(question) => questions.push(question),
            Message::Skip(skip) => skips.push(skip),
            Message::Advice(advice) => advices.push(advice),
            Message::Rejected(Rejected { reason, .. }) => {
                return Err(DaemonError::Rejected(reason).into())
            }
            Message::End => break,
            _ => {}
        }
    }
    if args.json {
        let failed = |e: serde_json::Error| CliError::Other(e.to_string());
        for question in &questions {
            println!("{}", serde_json::to_string(question).map_err(failed)?);
        }
        for skip in &skips {
            let tagged = serde_json::json!({ "skip": skip });
            println!("{}", serde_json::to_string(&tagged).map_err(failed)?);
        }
        for advice in &advices {
            let tagged = serde_json::json!({ "advice": advice });
            println!("{}", serde_json::to_string(&tagged).map_err(failed)?);
        }
        return Ok(());
    }
    let home = dirs::home_dir();
    for question in &questions {
        print!("{}", question_text(question, home.as_deref()));
        if let Some(advice) = advices.iter().find(|a| a.id == question.id) {
            println!(
                "    the model notes (untrusted): {}",
                safe(advice.note.as_str())
            );
        }
        if let Some(skip) = skips.iter().find(|s| s.id == question.id) {
            println!(
                "    the agent says (untrusted): {}",
                safe(skip.reason.as_str())
            );
        }
    }
    if questions.is_empty() {
        ui::status("questions", "none");
    }
    Ok(())
}

/// The text of one question, with its facts and its menu, on more than one
/// line. `home` is the home directory of the user, for the description of
/// a known place.
fn question_text(question: &Question, home: Option<&Path>) -> String {
    let ask = &question.ask;
    let mut text = format!(
        "{}  {}  {}\n    program {}, session {}, asked {}\n",
        question.id,
        ask.key,
        safe(&ask.request.to_string()),
        safe(&ask.program),
        ask.session,
        time_text(ask.asked),
    );
    if let Class::Sensitive(sensitive) = ask.class {
        text.push_str(&format!(
            "    warning: {}; only the exact target (--width 0)\n",
            sensitive.warning()
        ));
    }
    for line in context_lines(ask, home) {
        text.push_str(&format!("    {line}\n"));
    }
    for (i, target) in ask.menu.iter().enumerate() {
        text.push_str(&format!("    --width {i}  {}\n", safe(&target.to_string())));
    }
    text
}

/// The lines of the facts of a question, with no
/// indent and one fact on each line: the description of a known place, the
/// process and each parent, the program file, the working directory and
/// the earlier accesses of the program. `home` is the home directory of the
/// user. Each text that the program chose is in quotes, with its quotes and
/// control characters escaped, so it cannot look like a separator, a second
/// process or a decision.
pub(crate) fn context_lines(ask: &Ask, home: Option<&Path>) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(place) = describe_place(&ask.request, home) {
        // The class knows more secrets than the table of places, so a
        // sensitive access says so next to its description.
        let warning = match ask.class {
            Class::Sensitive(sensitive) => format!("; pent marks it as {}", sensitive.warning()),
            Class::Normal | Class::Pent => String::new(),
        };
        lines.push(format!("place: {}{warning}", safe(&place)));
    }
    let context = &ask.context;
    for (i, process) in context.chain().iter().enumerate() {
        let label = if i == 0 { "process" } else { "parent" };
        let words: Vec<String> = if process.command.is_empty() {
            vec![quoted(&process.name)]
        } else {
            process.command.iter().map(|w| quoted(w)).collect()
        };
        lines.push(format!("{label}: {}", words.join(" ")));
    }
    if let Some(exe) = context.chain().first().and_then(|p| p.exe.as_deref()) {
        lines.push(format!("program file: {}", quoted(exe)));
    }
    if let Some(cwd) = context.cwd() {
        lines.push(format!("directory: {}", quoted(cwd)));
    }
    for earlier in context.earlier() {
        // The decision comes first: no text of the program comes before it.
        let decision = match earlier.decision {
            Decision::Allow => "allowed",
            Decision::Deny => "refused",
        };
        let (kind, target) = match &earlier.request {
            Request::File { kind, path } => {
                (kind.name(), quoted(&path.as_path().to_string_lossy()))
            }
            Request::Domain(name) => ("domain", quoted(name.as_str())),
            Request::UnixSocket(path) => ("unix-socket", quoted(&path.as_path().to_string_lossy())),
            Request::Localhost(port) => ("localhost", port.to_string()),
        };
        lines.push(format!("earlier: {decision} {kind} {target}"));
    }
    lines
}

/// `text` in quotes, with each quote, backslash and control character
/// escaped, and each format character escaped by [`safe`].
fn quoted(text: &str) -> String {
    safe(&format!("{text:?}")).into_owned()
}

/// The deny of the agent, inside the sandbox: for this run and for the
/// exact target only.
async fn agent_deny(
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

/// `pent skip ID REASON`: send a question up to the human, inside the
/// sandbox.
pub(crate) async fn skip(args: &SkipArgs) -> Result<(), CliError> {
    let Some(socket) = crate::agent::agent_socket() else {
        return Err(CliError::Other(
            "pent skip works only inside the sandbox of pent run".to_string(),
        ));
    };
    let id: QuestionId = args.id.parse()?;
    let reason =
        AgentReason::try_from(args.reason.clone()).map_err(|e| CliError::Other(e.to_string()))?;
    agent_done(
        &socket,
        &AgentRequest::Skip(Skip { id, reason }),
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
    Err(CliError::Other("agent.sock gave no result".to_string()))
}

/// `pent denials` inside the sandbox: the refusals of this run.
async fn agent_denials(socket: &std::path::Path) -> Result<(), CliError> {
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
const MARK_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// `pent denials --new MARK_FILE` inside the sandbox: only the refusals at
/// or after the mark in the file. A new or empty file gives each refusal
/// of the list. With no new refusal it prints nothing, so a hook after each
/// tool call adds no line.
///
/// The command holds a lock on the file from the read of the mark to the
/// write of the new mark, so two calls at the same time do not show the
/// same lines and do not move the mark back. It opens no link.
async fn agent_new_denials(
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
fn open_mark_file(file: &std::path::Path) -> Result<std::fs::File, CliError> {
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
async fn lock_mark_file(marks: &std::fs::File, file: &std::path::Path) -> Result<(), CliError> {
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
fn read_mark(marks: &mut std::fs::File, file: &std::path::Path) -> Option<pent_rules::Mark> {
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
fn report_new(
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
        return Err(CliError::Other("agent.sock gave no mark".to_string()));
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

/// `pent denials [SESSION]`: show the refusals of a session.
pub(crate) async fn denials(args: &DenialsArgs) -> Result<(), CliError> {
    if let Some(socket) = crate::agent::agent_socket() {
        if args.session.is_some() {
            return Err(CliError::Other(
                "inside the sandbox of pent run, pent denials shows only this run".to_string(),
            ));
        }
        return match &args.new {
            Some(file) => agent_new_denials(&socket, file).await,
            None => agent_denials(&socket).await,
        };
    }
    if args.new.is_some() {
        return Err(CliError::Other(
            "pent denials --new works only inside the sandbox of pent run".to_string(),
        ));
    }
    let session: Option<SessionId> = args.session.as_deref().map(str::parse).transpose()?;
    let request = Message::Denials(session);
    let mut call = Call::send(&RuntimeDir::from_env(), &request).await?;
    let mut last: Option<SessionId> = None;
    loop {
        match call.next().await? {
            Message::Denial(denial) => {
                if last != Some(denial.event.session) {
                    println!("session {}  {}", denial.event.session, denial.key);
                    last = Some(denial.event.session);
                }
                println!("{}", denial_text(&denial));
            }
            Message::Rejected(Rejected { reason, .. }) => {
                return Err(DaemonError::Rejected(reason).into())
            }
            Message::End => break,
            _ => {}
        }
    }
    if last.is_none() {
        ui::status("denials", "none");
    }
    Ok(())
}

/// The text of one refusal, on one line.
fn denial_text(denial: &Denial) -> String {
    let event = &denial.event;
    let why = why_text(event.decided_by);
    format!(
        "  {}  {}  by {}  ({why})",
        time_text(event.time),
        safe(&event.request.to_string()),
        safe(&event.program),
    )
}

/// What decided an access, as text: `a rule`, `the deadline of question
/// k3m9tx`.
pub(crate) fn why_text(decided_by: DecidedBy) -> String {
    match decided_by {
        DecidedBy::Flag(_) => "a flag of pent run".to_string(),
        DecidedBy::Rule(_) => "a rule".to_string(),
        DecidedBy::Answer { question, .. } => format!("the answer to question {question}"),
        DecidedBy::Deadline { question } => format!("the deadline of question {question}"),
        DecidedBy::Hidden => "a file of pent (ENOENT)".to_string(),
        DecidedBy::Base(_) => "the base".to_string(),
    }
}

/// The text of a time, in UTC, or the milliseconds when the time is out of
/// the range of a date.
pub(crate) fn time_text(time: Timestamp) -> String {
    time.to_system_time()
        .and_then(format_date)
        .unwrap_or_else(|| format!("{} ms", time.0))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests;
