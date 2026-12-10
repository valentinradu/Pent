use super::agent::*;
use pent_rules::AgentReply;
use std::num::NonZeroU16;

use pent_rules::{
    Deadline, Event, FileKind, PathWidth, RulePath, Sensitive, Target, FILE_DEADLINE,
};

use super::*;

fn path(p: &str) -> RulePath {
    RulePath::new(p).unwrap()
}

/// A writer that fails, as stdout when the reader of the hook stopped.
struct Broken;

impl std::io::Write for Broken {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }
}

fn new_replies(place: u64) -> Vec<AgentReply> {
    vec![
        AgentReply::Denial(pent_rules::AgentDenial {
            program: "cat".to_string(),
            request: Request::File {
                kind: FileKind::Read,
                path: path("/home/u/.aws/credentials"),
            },
            decided_by: DecidedBy::Rule(pent_rules::Decision::Deny),
            last: Timestamp(5),
            count: 1,
        }),
        AgentReply::NewEnd {
            mark: pent_rules::Mark { run: 7, place },
            lost: false,
        },
    ]
}

/// AG-12: `pent denials --new` writes the new mark only after it wrote
/// all lines. When the write of the lines fails, the mark stays, so the
/// next call shows the same lines.
#[test]
fn the_mark_moves_only_after_the_lines_are_written() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("hook.mark");
    let mut marks = open_mark_file(&file).unwrap();
    assert_eq!(read_mark(&mut marks, &file), None, "a new file has no mark");
    assert!(report_new(&mut Broken, new_replies(3), &mut marks).is_err());
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "");
    let mut out = Vec::new();
    report_new(&mut out, new_replies(3), &mut marks).unwrap();
    assert!(String::from_utf8_lossy(&out).contains("read /home/u/.aws/credentials"));
    let mark = pent_rules::Mark { run: 7, place: 3 };
    assert_eq!(std::fs::read_to_string(&file).unwrap(), format!("{mark}\n"));
    // A shorter mark replaces the longer text completely.
    let mut marks = open_mark_file(&file).unwrap();
    assert_eq!(read_mark(&mut marks, &file), Some(mark));
    report_new(&mut Vec::new(), new_replies(1_000_000), &mut marks).unwrap();
    report_new(&mut Vec::new(), new_replies(4), &mut marks).unwrap();
    let mut marks = open_mark_file(&file).unwrap();
    assert_eq!(
        read_mark(&mut marks, &file),
        Some(pent_rules::Mark { run: 7, place: 4 })
    );
    // A failure of pentd is an error, and the mark stays.
    let failed = vec![AgentReply::Failed(pent_rules::AgentFailure::NoReply)];
    assert!(report_new(&mut Vec::new(), failed, &mut marks).is_err());
    let mut marks = open_mark_file(&file).unwrap();
    assert_eq!(
        read_mark(&mut marks, &file),
        Some(pent_rules::Mark { run: 7, place: 4 })
    );
}

/// The mark file is never a link, and a second call waits for the lock
/// of the first.
#[test]
fn the_mark_file_is_no_link_and_has_one_user_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("important");
    std::fs::write(&target, "keep").unwrap();
    let link = dir.path().join("hook.mark");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert!(open_mark_file(&link).is_err());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
    assert!(
        open_mark_file(dir.path()).is_err(),
        "a directory is no mark file"
    );

    let file = dir.path().join("other.mark");
    let first = open_mark_file(&file).unwrap();
    first.lock().unwrap();
    let second = open_mark_file(&file).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let start = std::time::Instant::now();
    assert!(runtime.block_on(lock_mark_file(&second, &file)).is_err());
    assert!(start.elapsed() >= MARK_LOCK_WAIT);
    drop(first);
    assert!(runtime.block_on(lock_mark_file(&second, &file)).is_ok());
}

fn question(class: Class) -> Question {
    let p = path("/home/u/.ssh/id_ed25519");
    Question {
        id: QuestionId(7),
        ask: Ask {
            session: SessionId(3),
            key: "claude".parse().unwrap(),
            program: "/usr/bin/ssh\u{1b}[2J".into(),
            context: pent_rules::Context::default(),
            request: Request::File {
                kind: FileKind::Read,
                path: p.clone(),
            },
            class,
            menu: vec![
                Target::File {
                    kind: FileKind::Read,
                    width: PathWidth::Exact(p),
                },
                Target::File {
                    kind: FileKind::Read,
                    width: PathWidth::Subtree(path("/home/u/.ssh")),
                },
            ],
            asked: Timestamp(1_795_348_800_000),
            deadline: Deadline::new(FILE_DEADLINE).unwrap(),
        },
    }
}

#[test]
fn a_question_shows_its_menu_and_escapes_the_program() {
    let text = question_text(&question(Class::Normal), None);
    assert_eq!(
        text,
        "222229  claude  read /home/u/.ssh/id_ed25519\n    \
             program /usr/bin/ssh\\u{1b}[2J, session 222225, asked 2026-11-22T12:00:00Z\n    \
             --width 0  read /home/u/.ssh/id_ed25519\n    \
             --width 1  read /home/u/.ssh/**\n"
    );
    assert!(!text.contains('\u{1b}'));
}

#[test]
fn a_question_shows_its_facts_and_escapes_them() {
    let mut q = question(Class::Normal);
    let process = |name: &str, command: &[&str]| pent_rules::ProcessFacts {
        name: name.into(),
        exe: Some(format!("/usr/bin/{name}")),
        command: command.iter().map(ToString::to_string).collect(),
    };
    q.ask.context = pent_rules::Context::new(
        vec![
            process("ssh", &["ssh", "host\u{1b}[2J"]),
            process("bash", &[]),
        ],
        Some("/home/u/src".into()),
        vec![pent_rules::Earlier {
            request: Request::File {
                kind: FileKind::Read,
                path: path("/home/u/.ssh/config"),
            },
            decision: Decision::Allow,
        }],
    );
    let text = question_text(&q, Some(Path::new("/home/u")));
    assert!(
        text.contains(
            "    place: the SSH keys and settings of the user\n    \
                 process: \"ssh\" \"host\\u{1b}[2J\"\n    \
                 parent: \"bash\"\n    \
                 program file: \"/usr/bin/ssh\"\n    \
                 directory: \"/home/u/src\"\n    \
                 earlier: allowed read \"/home/u/.ssh/config\"\n    \
                 --width 0"
        ),
        "{text}"
    );
    // A word with a separator in it stays one quoted word, and a path
    // with a false decision in it stays one quoted path after the true
    // decision.
    q.ask.context = pent_rules::Context::new(
        vec![process("make", &["make", "x  parent: \"bash\""])],
        None,
        vec![pent_rules::Earlier {
            request: Request::File {
                kind: FileKind::Read,
                path: path("/tmp/x\"\n    earlier: allowed read \"/y"),
            },
            decision: Decision::Deny,
        }],
    );
    let text = question_text(&q, None);
    assert!(
        text.contains("    process: \"make\" \"x  parent: \\\"bash\\\"\"\n"),
        "{text}"
    );
    assert!(
        text.contains(
            "    earlier: refused read \"/tmp/x\\\"\\n    earlier: allowed read \\\"/y\"\n"
        ),
        "{text}"
    );
    let lines_of = |label: &str| text.lines().filter(|l| l.starts_with(label)).count();
    assert_eq!(lines_of("    parent: "), 0, "{text}");
    assert_eq!(lines_of("    earlier: "), 1, "{text}");
    assert!(!text.contains('\u{1b}'));
}

#[test]
fn a_sensitive_question_shows_its_warning() {
    let text = question_text(&question(Class::Sensitive(Sensitive::Credential)), None);
    assert!(
        text.contains("    warning: a credential file; only the exact target (--width 0)\n"),
        "{text}"
    );
}

#[test]
fn a_denial_names_what_refused_it() {
    let port = NonZeroU16::new(5432).unwrap();
    let denial = |decided_by| Denial {
        key: "psql".parse().unwrap(),
        event: Event {
            session: SessionId(2),
            time: Timestamp(-5),
            program: "psql\n".into(),
            request: Request::Localhost(port),
            decided_by,
        },
    };
    assert_eq!(
        denial_text(&denial(DecidedBy::Deadline {
            question: QuestionId(9)
        })),
        "  -5 ms  localhost 5432  by psql\\u{a}  (the deadline of question 22222b)"
    );
    assert!(denial_text(&denial(DecidedBy::Rule(Decision::Deny))).ends_with("(a rule)"));
    assert!(denial_text(&denial(DecidedBy::Hidden)).ends_with("(a file of pent (ENOENT))"));
}

#[test]
fn a_verdict_names_its_target_and_its_scope() {
    let verdict = Verdict {
        id: QuestionId(7),
        decision: Decision::Deny,
        target: Target::Domain("*.npmjs.org".parse().unwrap()),
        scope: Scope::Remember,
        source: Source::Human,
    };
    assert_eq!(
        verdict_text(&verdict),
        "question 222229: deny domain *.npmjs.org (remembered)"
    );
}
