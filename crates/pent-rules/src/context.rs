//! The context of a question (`PLAN.md`, step 8.1): the facts that tell the
//! human why a program wants an access, with no model.
//!
//! `pent run` reads the facts when it asks: the chain of the processes from
//! the program up to the root of the sandbox, the working directory of the
//! program, and the earlier accesses of the same program in this run. A
//! connection through the proxy has no process, so its context is empty.
//!
//! Each fact comes from the sandboxed program (its name, its command line,
//! its directory), so each one is untrusted text: a screen shows it through
//! [`crate::safe`]. A context has limits: [`Context::new`] cuts the text to
//! fit them, and the decoder refuses a context that does not fit them. A
//! path has no limit of its own, so a question with a long path can be too
//! long for one line with its context: then `pent run` and pentd send it
//! without the context, and the question still goes.

use serde::{Deserialize, Serialize};

use crate::protocol::Request;
use crate::rule::Decision;

/// The most processes in a chain.
pub const MAX_CHAIN: usize = 8;

/// The most words of the command line of one process.
pub const MAX_ARGS: usize = 12;

/// The most bytes of one text (a name, a path, a word of a command line).
pub const MAX_TEXT_LEN: usize = 256;

/// The most earlier accesses in a context.
pub const MAX_EARLIER: usize = 8;

/// The most bytes of all the text of a context, with the text of each
/// earlier access (its kind and its target, as [`Request`] shows them).
/// The JSON form of the text is at most six times as long, with a few
/// bytes more for each field name.
pub const MAX_CONTEXT_LEN: usize = 4096;

// The program of the access always fits: its name, its program file and
// its command line take less than the whole budget.
const _: () = assert!((MAX_ARGS + 2) * MAX_TEXT_LEN <= MAX_CONTEXT_LEN);

/// The mark at the end of a cut text.
const CUT: &str = "…";

/// One process of a chain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessFacts {
    /// The name of the process (`comm`).
    pub name: String,
    /// The program file of the process, when pent can read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    /// The command line. When the process has more than [`MAX_ARGS`] words,
    /// the last word says how many words are not here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
}

/// An earlier access of the same program in the same run, and its
/// decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Earlier {
    /// The access.
    pub request: Request,
    /// The decision that it got.
    pub decision: Decision,
}

/// The facts of a question. Make it with [`Context::new`]. An empty context
/// takes no memory beyond a pointer, so a message stays small.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Facts", into = "Facts")]
pub struct Context(Option<Box<Facts>>);

/// The fields of a [`Context`], as they are on the wire.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Facts {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    chain: Vec<ProcessFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    earlier: Vec<Earlier>,
}

/// A context on the wire does not fit the limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the context of a question does not fit its limits")]
pub struct ContextTooLong;

impl TryFrom<Facts> for Context {
    type Error = ContextTooLong;

    fn try_from(facts: Facts) -> Result<Self, Self::Error> {
        if facts.fits() {
            Ok(Self::of(facts))
        } else {
            Err(ContextTooLong)
        }
    }
}

impl From<Context> for Facts {
    fn from(context: Context) -> Self {
        context.0.map(|facts| *facts).unwrap_or_default()
    }
}

impl Context {
    /// A context with the chain `chain` (the program first, then each
    /// parent), the working directory `cwd` and the earlier accesses
    /// `earlier` (the oldest first). The text goes in this order until
    /// [`MAX_CONTEXT_LEN`]: the program, the directory, the newest earlier
    /// accesses, then the parents. A long text is cut, and a part that does
    /// not fit is left out.
    #[must_use]
    pub fn new(chain: Vec<ProcessFacts>, cwd: Option<String>, earlier: Vec<Earlier>) -> Self {
        let mut budget = MAX_CONTEXT_LEN;
        let mut take = |len: usize| match budget.checked_sub(len) {
            Some(left) => {
                budget = left;
                true
            }
            None => false,
        };
        let mut chain = chain.into_iter().take(MAX_CHAIN).map(clip_process);
        let program = chain.next().filter(|p| take(process_len(p)));
        let cwd = cwd.map(clip).filter(|c| take(c.len()));
        let mut kept: Vec<Earlier> = earlier
            .into_iter()
            .rev()
            .take(MAX_EARLIER)
            .filter(|e| take(earlier_len(e)))
            .collect();
        kept.reverse();
        let mut processes: Vec<ProcessFacts> = program.into_iter().collect();
        if !processes.is_empty() {
            // A gap breaks the chain, so the first parent that does not fit
            // ends it.
            processes.extend(chain.take_while(|p| take(process_len(p))));
        }
        Self::of(Facts {
            chain: processes,
            cwd,
            earlier: kept,
        })
    }

    /// The context of `facts`, with no memory for no fact.
    fn of(facts: Facts) -> Self {
        if facts == Facts::default() {
            Self(None)
        } else {
            Self(Some(Box::new(facts)))
        }
    }

    /// The chain: the program of the access first, then each parent, up to
    /// the root of the sandbox or to [`MAX_CHAIN`] processes.
    #[must_use]
    pub fn chain(&self) -> &[ProcessFacts] {
        self.0.as_ref().map_or(&[], |f| &f.chain)
    }

    /// The working directory of the program.
    #[must_use]
    pub fn cwd(&self) -> Option<&str> {
        self.0.as_ref().and_then(|f| f.cwd.as_deref())
    }

    /// The earlier accesses of the program in this run, the oldest first.
    #[must_use]
    pub fn earlier(&self) -> &[Earlier] {
        self.0.as_ref().map_or(&[], |f| &f.earlier)
    }

    /// Return true if the context holds no fact.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_none()
    }
}

impl Facts {
    /// Return true if the facts fit each limit.
    fn fits(&self) -> bool {
        let texts_fit = self.chain.iter().all(|p| {
            p.command.len() <= MAX_ARGS
                && std::iter::once(&p.name)
                    .chain(&p.exe)
                    .chain(&p.command)
                    .all(|t| t.len() <= MAX_TEXT_LEN)
        }) && self.cwd.as_ref().is_none_or(|c| c.len() <= MAX_TEXT_LEN);
        let total = self
            .chain
            .iter()
            .map(process_len)
            .chain(self.cwd.as_ref().map(String::len))
            .chain(self.earlier.iter().map(earlier_len))
            .fold(0_usize, usize::saturating_add);
        texts_fit
            && self.chain.len() <= MAX_CHAIN
            && self.earlier.len() <= MAX_EARLIER
            && total <= MAX_CONTEXT_LEN
    }
}

/// Cut `text` to at most [`MAX_TEXT_LEN`] bytes, at the end of a
/// character, with a mark at the end.
fn clip(text: String) -> String {
    if text.len() <= MAX_TEXT_LEN {
        return text;
    }
    let mut end = MAX_TEXT_LEN.saturating_sub(CUT.len());
    while !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let mut out = text.get(..end).unwrap_or_default().to_string();
    out.push_str(CUT);
    out
}

/// Cut each text of `process`, and its command line to [`MAX_ARGS`] words.
fn clip_process(process: ProcessFacts) -> ProcessFacts {
    let words = process.command.len();
    let mut command: Vec<String> = process.command.into_iter().map(clip).collect();
    if words > MAX_ARGS {
        command.truncate(MAX_ARGS.saturating_sub(1));
        let left = words.saturating_sub(command.len());
        command.push(format!("{CUT}({left} more)"));
    }
    ProcessFacts {
        name: clip(process.name),
        exe: process.exe.map(clip),
        command,
    }
}

/// The bytes of text of `process`.
fn process_len(process: &ProcessFacts) -> usize {
    std::iter::once(&process.name)
        .chain(&process.exe)
        .chain(&process.command)
        .map(String::len)
        .fold(0_usize, usize::saturating_add)
}

/// The bytes of text of `earlier`: the text of its request.
fn earlier_len(earlier: &Earlier) -> usize {
    earlier.request.to_string().len()
}

#[cfg(test)]
#[allow(clippy::panic)] // a test that reaches a branch it must not reach fails
mod tests {
    use super::*;
    use crate::rule::{FileKind, RulePath};

    fn process(name: &str, command: &[&str]) -> ProcessFacts {
        ProcessFacts {
            name: name.to_string(),
            exe: Some(format!("/usr/bin/{name}")),
            command: command.iter().map(ToString::to_string).collect(),
        }
    }

    fn read(path: &str) -> Earlier {
        Earlier {
            request: Request::File {
                kind: FileKind::Read,
                path: RulePath::new(path).unwrap_or_else(|e| panic!("{e}")),
            },
            decision: Decision::Allow,
        }
    }

    fn round_trip(context: &Context) -> Result<Context, serde_json::Error> {
        serde_json::to_string(context).and_then(|text| serde_json::from_str(&text))
    }

    #[test]
    fn a_small_context_keeps_each_fact_and_survives_the_wire() {
        let context = Context::new(
            vec![process("cargo", &["cargo", "build"]), process("bash", &[])],
            Some("/home/u/src/app".to_string()),
            vec![read("/home/u/.cargo/config.toml")],
        );
        assert_eq!(context.chain().len(), 2);
        assert_eq!(context.cwd(), Some("/home/u/src/app"));
        assert_eq!(context.earlier().len(), 1);
        assert!(matches!(round_trip(&context), Ok(c) if c == context));
        // An empty context is an empty object on the wire.
        assert_eq!(
            serde_json::to_string(&Context::default()).ok().as_deref(),
            Some("{}")
        );
    }

    #[test]
    fn a_long_text_is_cut_at_the_end_of_a_character() {
        let long = "é".repeat(MAX_TEXT_LEN);
        let context = Context::new(vec![process(&long, &[])], Some(long.clone()), Vec::new());
        let name = context
            .chain()
            .first()
            .map(|p| p.name.as_str())
            .unwrap_or_default();
        assert!(name.len() <= MAX_TEXT_LEN, "{}", name.len());
        assert!(name.ends_with(CUT), "{name}");
        assert!(context.cwd().is_some_and(|c| c.len() <= MAX_TEXT_LEN));
        assert!(matches!(round_trip(&context), Ok(c) if c == context));
    }

    #[test]
    fn a_long_command_line_keeps_its_first_words_and_counts_the_rest() {
        let words: Vec<String> = (0..40).map(|i| format!("w{i}")).collect();
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        let context = Context::new(vec![process("make", &words)], None, Vec::new());
        let command = context
            .chain()
            .first()
            .map(|p| p.command.clone())
            .unwrap_or_default();
        assert_eq!(command.len(), MAX_ARGS);
        assert_eq!(command.get(MAX_ARGS - 2).map(String::as_str), Some("w10"));
        assert_eq!(command.last().map(String::as_str), Some("…(29 more)"));
    }

    #[test]
    fn the_budget_keeps_the_program_and_the_newest_accesses_first() {
        let full = |c: char| c.to_string().repeat(MAX_TEXT_LEN);
        let big: Vec<String> = (0..MAX_ARGS).map(|_| full('a')).collect();
        let big: Vec<&str> = big.iter().map(String::as_str).collect();
        // Each process takes most of the budget.
        let chain = vec![process("prog", &big), process("parent", &big)];
        let earlier: Vec<Earlier> = (0..20).map(|i| read(&format!("/f{i}"))).collect();
        let context = Context::new(chain, Some("/w".to_string()), earlier);
        assert!(Facts::from(context.clone()).fits());
        assert_eq!(
            context.chain().first().map(|p| p.name.as_str()),
            Some("prog")
        );
        // The parent does not fit after the program.
        assert_eq!(context.chain().len(), 1);
        // The newest accesses stay, the oldest first.
        let paths: Vec<String> = context
            .earlier()
            .iter()
            .map(|e| e.request.to_string())
            .collect();
        assert_eq!(paths.len(), MAX_EARLIER);
        assert_eq!(paths.first().map(String::as_str), Some("read /f12"));
        assert_eq!(paths.last().map(String::as_str), Some("read /f19"));
    }

    #[test]
    fn a_long_chain_stops_at_its_limit() {
        let chain: Vec<ProcessFacts> = (0..20).map(|i| process(&format!("p{i}"), &[])).collect();
        let context = Context::new(chain, None, Vec::new());
        assert_eq!(context.chain().len(), MAX_CHAIN);
    }

    #[test]
    fn the_decoder_refuses_a_context_over_a_limit() {
        let long = "x".repeat(MAX_TEXT_LEN + 1);
        let refused = [
            format!(r#"{{"cwd":"{long}"}}"#),
            format!(r#"{{"chain":[{{"name":"{long}"}}]}}"#),
            format!(
                r#"{{"chain":[{}]}}"#,
                [r#"{"name":"a"}"#; MAX_CHAIN + 1].join(",")
            ),
            format!(
                r#"{{"chain":[{{"name":"a","command":[{}]}}]}}"#,
                vec![r#""w""#; MAX_ARGS + 1].join(",")
            ),
            // Each text fits, but the sum does not.
            format!(
                r#"{{"chain":[{{"name":"a","command":[{}]}},{{"name":"b","command":[{}]}}]}}"#,
                vec![format!(r#""{}""#, "y".repeat(MAX_TEXT_LEN)); MAX_ARGS].join(","),
                vec![format!(r#""{}""#, "y".repeat(MAX_TEXT_LEN)); MAX_ARGS].join(","),
            ),
            r#"{"other":1}"#.to_string(),
        ];
        for text in refused {
            assert!(serde_json::from_str::<Context>(&text).is_err(), "{text}");
        }
    }
}
