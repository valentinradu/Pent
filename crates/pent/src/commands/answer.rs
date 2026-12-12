//! `pent allow`, `pent deny`, `pent questions` and `pent denials`: the
//! clients of pentd for a script or a terminal.
//!
//! Inside the sandbox of `pent run` ([`crate::agent::RUN_SOCK_VAR`] is
//! set), `pent denials`, `pent deny` and `pent justify` use `run.sock`, and
//! `pent allow` fails: the agent cannot allow.
//!
//! Each command sends one request to pentd (see [`Call`]). The data goes to
//! stdout, and the status goes to stderr. Each text that a program chose (a
//! path, a name, a command) goes through [`safe`], so it cannot hold a
//! control character for the terminal.

mod agent;

use std::path::Path;

use pent_rules::{
    describe_place, format_date, safe, Answer, Ask, Class, DecidedBy, Decision, Denial, MenuIndex,
    Message, Question, QuestionId, RejectReason, Rejected, Request, Scope, SessionId, Source,
    Timestamp, Verdict,
};
use pent_settings::RuntimeDir;

use crate::cli::{AnswerArgs, DenialsArgs, QuestionsArgs};
use crate::daemon::call::Call;
use crate::daemon::DaemonError;
use crate::error::CliError;
use crate::ui;
pub(crate) use agent::justify;
use agent::{agent_denials, agent_deny, agent_new_denials};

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
/// skipped shows its reason as untrusted text; with `--json`, each justification is
/// one more line `{"justify":{...}}` after the questions, so a script cannot
/// take it for a question.
pub(crate) async fn questions(args: &QuestionsArgs) -> Result<(), CliError> {
    let mut call = Call::send(&RuntimeDir::from_env(), &Message::Questions).await?;
    let mut questions = Vec::new();
    let mut justifications = Vec::new();
    loop {
        match call.next().await? {
            Message::Question(question) => questions.push(question),
            Message::Justify(justification) => justifications.push(justification),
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
        for justification in &justifications {
            let tagged = serde_json::json!({ "justify": justification });
            println!("{}", serde_json::to_string(&tagged).map_err(failed)?);
        }
        return Ok(());
    }
    let home = dirs::home_dir();
    for question in &questions {
        print!("{}", question_text(question, home.as_deref()));
        if let Some(justification) = justifications.iter().find(|s| s.id == question.id) {
            println!(
                "    the agent says (untrusted): {}",
                safe(justification.reason.as_str())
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
    let why = event_why(event);
    format!(
        "  {}  {}  by {}  ({})",
        time_text(event.time),
        safe(&event.request.to_string()),
        safe(&event.program),
        safe(&why),
    )
}

/// What decided the access of `event`, with the layer and the line of a
/// policy when the event names them.
pub(crate) fn event_why(event: &pent_rules::Event) -> String {
    match &event.cause {
        Some(cause) => cause_text(cause),
        None => why_text(event.decided_by),
    }
}

/// The layer and the line of a policy, as text: `.pent.toml of /p/app:
/// deny read /p/app/.env`, `the global policy: outside the only list of
/// network`.
pub(crate) fn cause_text(cause: &pent_rules::PolicyCause) -> String {
    use pent_rules::{CauseLine, LayerName};
    let layer = match &cause.layer {
        LayerName::Global => "the global policy".to_string(),
        LayerName::Project(dir) => {
            format!("{}", dir.as_path().join(pent_rules::PROJECT_FILE).display())
        }
    };
    let line = match &cause.line {
        CauseLine::Rule(target) => format!("deny {target}"),
        CauseLine::Only(area) => format!("outside the only list of {}", area.name()),
        CauseLine::Default(area) => format!("the default of {}", area.name()),
    };
    format!("{layer}: {line}")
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
