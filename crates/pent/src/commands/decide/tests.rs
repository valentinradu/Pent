use pent_rules::{FsOp, Message, NetProtocol, ProcessInfo, Question, Scope, Verdict};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;
use tokio::sync::mpsc;

use std::os::unix::ffi::OsStrExt as _;

use super::*;

fn key() -> RuleKey {
    "cargo".parse().unwrap()
}

fn path(p: &str) -> RulePath {
    RulePath::new(p).unwrap()
}

fn rule(target: Target, decision: Decision) -> Rule {
    Rule {
        target,
        decision,
        source: Source::Human,
        created: SystemTime::UNIX_EPOCH,
        workspace: None,
    }
}

fn file(kind: FileKind, width: PathWidth, decision: Decision) -> Rule {
    rule(Target::File { kind, width }, decision)
}

fn set(rules: Vec<Rule>) -> RuleSet {
    RuleSet { key: key(), rules }
}

fn domain(name: &str) -> Request {
    Request::Domain(name.parse().unwrap())
}

fn read(p: &str) -> Request {
    Request::File {
        kind: FileKind::Read,
        path: path(p),
    }
}

fn classes() -> Option<Classes> {
    Some(Classes::new(Path::new("/home/u"), &[]))
}

#[test]
fn a_graft_needs_a_clean_subtree() {
    let sub = |p: &str| PathWidth::Subtree(path(p));
    let target = |p: &str| Target::File {
        kind: FileKind::Read,
        width: sub(p),
    };
    let rules = set(vec![
        file(FileKind::Read, sub("/home/u/src"), Decision::Allow),
        file(FileKind::Read, sub("/home/u/src/secret"), Decision::Deny),
    ]);
    let decider = Decider::new(set(vec![]), rules, classes(), None);
    // A clean subtree may be a graft.
    assert!(decider.graft_plan(&target("/home/u/projects")).is_some());
    // A deny rule inside, a sensitive location inside, an exact width.
    assert!(decider.graft_plan(&target("/home/u/src")).is_none());
    assert!(decider.graft_plan(&target("/home/u")).is_none());
    assert!(decider.graft_plan(&target("/home/u/.ssh")).is_none());
    // The children of a width with a directory of pent:
    // pent and a missing credential stay with FUSE, a clean child may
    // be a graft.
    assert!(decider.graft_plan(&target("/home/u/.config")).is_none());
    assert!(decider
        .graft_plan(&target("/home/u/.config/pent"))
        .is_none());
    assert!(decider.graft_plan(&target("/home/u/.config/gh")).is_none());
    assert!(decider
        .graft_plan(&target("/home/u/.config/nvim"))
        .is_some());
    assert!(decider
        .graft_plan(&Target::File {
            kind: FileKind::Read,
            width: PathWidth::Exact(path("/home/u/projects")),
        })
        .is_none());
    // A graft gives more than its kind: a write graft reads and lists,
    // a read graft lists. A deny rule of such a kind inside the width
    // stops the graft too.
    let kinds = set(vec![
        file(FileKind::Write, sub("/home/u/w"), Decision::Allow),
        file(FileKind::Read, sub("/home/u/w/secret"), Decision::Deny),
        file(FileKind::Read, sub("/home/u/r"), Decision::Allow),
        file(FileKind::List, sub("/home/u/r/private"), Decision::Deny),
    ]);
    let decider = Decider::new(set(vec![]), kinds, classes(), None);
    let of = |kind, p: &str| Target::File {
        kind,
        width: sub(p),
    };
    assert!(decider
        .graft_plan(&of(FileKind::Write, "/home/u/w"))
        .is_none());
    assert!(decider
        .graft_plan(&of(FileKind::Read, "/home/u/r"))
        .is_none());
    // Without the classes of the user no graft is safe.
    let blind = Decider::new(set(vec![]), set(vec![]), None, None);
    assert!(blind.graft_plan(&target("/home/u/projects")).is_none());
}

#[test]
fn the_target_of_a_decision_is_the_rule_that_allowed_it() {
    let wide = file(
        FileKind::Read,
        PathWidth::Subtree(path("/home/u/projects")),
        Decision::Allow,
    );
    let flag = file(
        FileKind::Read,
        PathWidth::Subtree(path("/home/u/notes")),
        Decision::Allow,
    );
    let decider = Decider::new(
        set(vec![flag.clone()]),
        set(vec![wide.clone()]),
        classes(),
        None,
    );
    let request = read("/home/u/projects/a/b");
    assert_eq!(
        decider.target_of(&request, DecidedBy::Rule(Decision::Allow)),
        Some(wide.target)
    );
    assert_eq!(
        decider.target_of(&read("/home/u/notes/x"), DecidedBy::Flag(Decision::Allow)),
        Some(flag.target)
    );
    // A refusal and the base have no target.
    assert_eq!(
        decider.target_of(&request, DecidedBy::Rule(Decision::Deny)),
        None
    );
    assert_eq!(
        decider.target_of(&request, DecidedBy::Base(Decision::Allow)),
        None
    );
}

/// SEC-3 (`docs/audit/security-10.1.md`): `SandboxPaths` keeps no
/// width, and the FUSE server reads a path of it that is not a file as
/// a tree (`AccessPolicy::for_fuse` keeps a missing path, and
/// `rights_in_area` adds the rights of each parent). An exact rule on a
/// missing path thus stays out of the static list, and the chain
/// answers it for that path only. A rule on a file goes in: the FUSE
/// server gives it only its own path
/// (`linux::tests::rules::a_rule_on_a_file_gives_nothing_below_its_path_in_an_area`).
/// A subtree on a missing path keeps its tree. `~/.config/git` holds
/// `config` and `hooks`, which run code outside the sandbox.
#[test]
fn an_exact_rule_on_a_missing_directory_gives_no_tree() {
    let rules = set(vec![
        file(
            FileKind::Write,
            PathWidth::Exact(path("/home/u/.config/git")),
            Decision::Allow,
        ),
        file(
            FileKind::Write,
            PathWidth::Subtree(path("/home/u/made")),
            Decision::Allow,
        ),
    ]);
    // The directory does not exist at the start of the run.
    let grants = Grants::of(&rules, classes().as_ref(), |_| PathKind::Missing);
    assert!(
        !grants
            .paths
            .read_write
            .contains(&"/home/u/.config/git".to_string()),
        "the exact rule went into the static list as a tree: {:?}",
        grants.paths.read_write
    );
    assert!(grants
        .held_back
        .iter()
        .any(|(t, why)| t.to_string() == "write /home/u/.config/git" && *why == HeldBack::Missing));
    assert_eq!(grants.paths.read_write, vec!["/home/u/made"]);
    // The chain answers the exact rule for the path itself, and for no
    // path below it.
    let decider = Decider::new(set(vec![]), rules, classes(), None);
    let write = |p: &str| Request::File {
        kind: FileKind::Write,
        path: path(p),
    };
    assert_eq!(
        decider
            .known(&write("/home/u/.config/git"))
            .map(DecidedBy::decision),
        Some(Decision::Allow)
    );
    assert_eq!(decider.known(&write("/home/u/.config/git/config")), None);
    // A file at the start goes into the static list.
    let file_rule = set(vec![file(
        FileKind::Write,
        PathWidth::Exact(path("/home/u/notes.txt")),
        Decision::Allow,
    )]);
    let grants = Grants::of(&file_rule, classes().as_ref(), |_| PathKind::File);
    assert_eq!(grants.paths.read_write, vec!["/home/u/notes.txt"]);
}

/// SEC-2: a temporary sibling takes the answer of its target only when
/// a write of its own path is in the normal class. SEC-4: a directory
/// moves into or out of a place of the guard list that matches file
/// names at any depth only file by file.
#[test]
fn the_sandbox_sees_the_class_of_a_sibling_and_of_a_moved_directory() {
    let decider = Decider::new(set(vec![]), set(vec![]), classes(), None);
    let site = "/home/u/.local/lib/python3.13/site-packages";
    assert!(decider.normal_write(&Path::new(site).join("evil")));
    assert!(decider.normal_write(&Path::new(site).join("evil.tmp")));
    for p in [
        format!("{site}/evil.pth"),
        "/home/u/.bashrc".to_string(),
        "/home/u/.config/pent/x".to_string(),
        "/home/u/.ssh".to_string(),
    ] {
        assert!(!decider.normal_write(Path::new(&p)), "{p}");
    }
    let app = Path::new("/home/u/projects/app");
    let pkg = Path::new(site).join("pkg");
    assert!(decider.moves_guard(app, &pkg), "a tree moves in");
    assert!(decider.moves_guard(&pkg, app), "a tree moves out");
    assert!(decider.moves_guard(Path::new("/home/u/.ssh/keys"), app));
    assert!(decider.moves_guard(&pkg, Path::new("/home/u/.ssh/keys")));
    // A move in the same name area, or outside each area, carries no
    // name to a new rule.
    assert!(!decider.moves_guard(&pkg, &Path::new(site).join("pkg-tmp")));
    assert!(!decider.moves_guard(app, Path::new("/home/u/projects/b")));
    // A directory that holds a directory of pent moves only file by
    // file, out of its place or into it.
    let config = Path::new("/home/u/.config");
    assert!(
        decider.moves_guard(config, app),
        "the files of pent move out"
    );
    assert!(
        decider.moves_guard(app, config),
        "a tree moves in as ~/.config"
    );
    // Without the classes of the user no path is normal, and no class
    // check stops a move of a directory.
    let blind = Decider::new(set(vec![]), set(vec![]), None, None);
    assert!(!blind.normal_write(Path::new("/home/u/projects/app/x")));
    assert!(!blind.moves_guard(app, &pkg));
}

/// SEC-4: the FUSE server checks a rename as a write of the old and of
/// the new entry. A write of `~/.ssh` is sensitive: a wide rule does
/// not allow it, and the question offers only the exact target.
#[test]
fn a_rename_of_a_directory_with_a_guard_location_asks_as_sensitive() {
    let wide = set(vec![file(
        FileKind::Write,
        PathWidth::Subtree(path("/home/u/x")),
        Decision::Allow,
    )]);
    let decider = Decider::new(set(vec![]), wide, classes(), None);
    let write = |p: &str| Request::File {
        kind: FileKind::Write,
        path: path(p),
    };
    // The entry of `~/.ssh` is sensitive, for a move out and for a move
    // in; the other entry of the move (`~/x/keys`) is normal.
    for entry in ["/home/u/.ssh", "/home/u/.config/git", "/home/u/.cargo"] {
        let (class, menu) = classes().unwrap().decide(&write(entry));
        assert!(matches!(class, Class::Sensitive(_)), "{entry}: {class:?}");
        assert_eq!(menu.len(), 1, "{entry}: {menu:?}");
        assert_eq!(decider.known(&write(entry)), None, "{entry}");
    }
    assert_eq!(
        decider
            .known(&write("/home/u/x/keys"))
            .map(DecidedBy::decision),
        Some(Decision::Allow)
    );
}

#[test]
fn the_grants_hold_back_what_a_static_layer_cannot_hold() {
    let port = NonZeroU16::new(5432).unwrap();
    let rules = set(vec![
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/.cargo/registry")),
            Decision::Allow,
        ),
        file(
            FileKind::Write,
            PathWidth::Exact(path("/home/u/notes.txt")),
            Decision::Allow,
        ),
        file(
            FileKind::Exec,
            PathWidth::Subtree(path("/opt/tool")),
            Decision::Allow,
        ),
        // A directory with an exact width: Landlock gives the tree.
        file(
            FileKind::Read,
            PathWidth::Exact(path("/srv/data")),
            Decision::Allow,
        ),
        // A hole: the deny is inside the allow.
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/src")),
            Decision::Allow,
        ),
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/src/secret")),
            Decision::Deny,
        ),
        // The files of pent, below and above.
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/.config/pent")),
            Decision::Allow,
        ),
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/.config")),
            Decision::Allow,
        ),
        // A subtree on a credential, and an exact rule on one.
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/.ssh")),
            Decision::Allow,
        ),
        file(
            FileKind::Read,
            PathWidth::Exact(path("/home/u/.ssh/id_ed25519")),
            Decision::Allow,
        ),
        // The guard stops only a write in `~/bin`: a read rule applies,
        // and a write rule does not.
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/bin")),
            Decision::Allow,
        ),
        file(
            FileKind::Write,
            PathWidth::Subtree(path("/home/u/bin")),
            Decision::Allow,
        ),
        rule(
            Target::Domain("*.crates.io".parse().unwrap()),
            Decision::Allow,
        ),
        rule(Target::Domain("evil.org".parse().unwrap()), Decision::Deny),
        rule(Target::UnixSocket(path("/run/x.sock")), Decision::Allow),
        rule(Target::Localhost(port), Decision::Allow),
    ]);
    let classes = classes();
    let grants = Grants::of(&rules, classes.as_ref(), |p| {
        if p == Path::new("/srv/data") {
            PathKind::Directory
        } else {
            PathKind::File
        }
    });
    assert_eq!(
        grants.paths.read,
        vec![
            "/home/u/.cargo/registry",
            "/opt/tool",
            "/home/u/.ssh/id_ed25519",
            "/home/u/bin"
        ]
    );
    assert_eq!(grants.paths.read_write, vec!["/home/u/notes.txt"]);
    assert_eq!(grants.paths.execute, vec!["/opt/tool"]);
    assert_eq!(
        grants.paths.traversal,
        vec!["/home/u/.cargo", "/home/u", "/home", "/opt", "/home/u/.ssh"]
    );
    assert_eq!(grants.domains, vec!["*.crates.io"]);
    assert_eq!(grants.unix_sockets, vec![PathBuf::from("/run/x.sock")]);
    assert_eq!(grants.ports, vec![port]);
    let held: Vec<(String, HeldBack)> = grants
        .held_back
        .iter()
        .map(|(t, why)| (t.to_string(), *why))
        .collect();
    assert_eq!(
        held,
        vec![
            ("read /srv/data".to_string(), HeldBack::Directory),
            ("read /home/u/src/**".to_string(), HeldBack::Hole),
            (
                "read /home/u/.config/pent/**".to_string(),
                HeldBack::PentFiles
            ),
            ("read /home/u/.config/**".to_string(), HeldBack::Sensitive),
            ("read /home/u/.ssh/**".to_string(), HeldBack::Sensitive),
            ("write /home/u/bin/**".to_string(), HeldBack::Sensitive),
        ]
    );
    // Without the classes, no subtree goes into Landlock; an exact rule
    // does.
    let blind = Grants::of(&rules, None, |_| PathKind::File);
    assert_eq!(
        blind.paths.read,
        vec!["/srv/data", "/home/u/.ssh/id_ed25519"]
    );
    assert!(blind.paths.execute.is_empty());
    assert_eq!(blind.paths.read_write, vec!["/home/u/notes.txt"]);
}

#[test]
fn a_static_grant_holds_each_kind_that_the_sandbox_gives() {
    let rules = set(vec![
        // An exec rule includes the read, so it goes into both lists.
        file(
            FileKind::Exec,
            PathWidth::Subtree(path("/opt/tool")),
            Decision::Allow,
        ),
        // Landlock gives a write grant the right to run a file, so an
        // exec deny inside a write allow makes a hole.
        file(
            FileKind::Write,
            PathWidth::Subtree(path("/srv/proj")),
            Decision::Allow,
        ),
        file(
            FileKind::Exec,
            PathWidth::Subtree(path("/srv/proj/bin")),
            Decision::Deny,
        ),
        // The sandbox reads a trailing `*` as a pattern.
        file(
            FileKind::Read,
            PathWidth::Exact(path("/home/u/.ssh*")),
            Decision::Allow,
        ),
    ]);
    let classes = classes();
    let grants = Grants::of(&rules, classes.as_ref(), |_| PathKind::File);
    assert_eq!(grants.paths.read, vec!["/opt/tool"]);
    assert_eq!(grants.paths.execute, vec!["/opt/tool"]);
    assert!(grants.paths.read_write.is_empty());
    let held: Vec<(String, HeldBack)> = grants
        .held_back
        .iter()
        .map(|(t, why)| (t.to_string(), *why))
        .collect();
    assert_eq!(
        held,
        vec![
            ("write /srv/proj/**".to_string(), HeldBack::Hole),
            ("read /home/u/.ssh*".to_string(), HeldBack::PathForm),
        ]
    );
    // A path that is not UTF-8.
    let latin = std::ffi::OsStr::from_bytes(b"/srv/caf\xe9");
    let rules = set(vec![file(
        FileKind::Read,
        PathWidth::Exact(RulePath::new(latin).unwrap()),
        Decision::Allow,
    )]);
    let grants = Grants::of(&rules, classes.as_ref(), |_| PathKind::File);
    assert!(grants.paths.read.is_empty());
    assert_eq!(grants.held_back.len(), 1);
    assert_eq!(
        grants.held_back.first().map(|h| h.1),
        Some(HeldBack::PathForm)
    );
}

/// A rule on a socket of pent does not reach the sandbox at the start,
/// as it does not during the run.
#[test]
fn no_rule_gives_a_socket_of_pent_at_the_start() {
    let runtime = PathBuf::from("/run/user/1000/pent");
    let classes = Some(Classes::new(
        Path::new("/home/u"),
        std::slice::from_ref(&runtime),
    ));
    let socket = RulePath::new(runtime.join("pentd.sock")).unwrap();
    let other = RulePath::new("/run/x.sock").unwrap();
    let rules = set(vec![
        rule(Target::UnixSocket(socket.clone()), Decision::Allow),
        rule(Target::UnixSocket(other), Decision::Allow),
    ]);
    let grants = Grants::of(&rules, classes.as_ref(), |_| PathKind::File);
    assert_eq!(grants.unix_sockets, vec![PathBuf::from("/run/x.sock")]);
    assert_eq!(
        grants.held_back,
        vec![(Target::UnixSocket(socket), HeldBack::PentFiles)]
    );
}

/// A connection to a loopback address or a name below `localhost` is a
/// request of a port, as the proxy sees it; another address names no
/// rule.
#[test]
fn a_loopback_connection_is_a_port_request() {
    let key: RuleKey = "cargo".parse().unwrap();
    let connect = |host: &str| pent_rules::WatchEvent::Connect {
        host: host.to_string(),
        port: 5432,
        protocol: pent_rules::NetProtocol::Socks5,
        outcome: pent_rules::Outcome::Allowed,
    };
    let port = Request::Localhost(std::num::NonZeroU16::new(5432).unwrap());
    for host in [
        "localhost",
        "db.localhost",
        "LOCALHOST.",
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
    ] {
        assert_eq!(
            request_of(&connect(host), &key).map(|r| r.1),
            Some(port.clone()),
            "{host}"
        );
    }
    assert!(request_of(&connect("10.0.0.1"), &key).is_none());
    assert_eq!(
        request_of(&connect("crates.io"), &key).map(|r| r.1),
        Some(Request::Domain("crates.io".parse().unwrap()))
    );
}

/// The port of the advisor is in the pent class: no rule and no flag
/// opens it, at the start or during the run.
#[test]
fn no_rule_opens_the_port_of_the_advisor() {
    let advisor = std::num::NonZeroU16::new(8012).unwrap();
    let classes = Some(Classes::new(Path::new("/home/u"), &[]).with_pent_ports(&[advisor]));
    let allow = || set(vec![rule(Target::Localhost(advisor), Decision::Allow)]);
    let grants = Grants::of(&allow(), classes.as_ref(), |_| PathKind::File);
    assert!(grants.ports.is_empty());
    assert_eq!(
        grants.held_back.first().map(|h| h.1),
        Some(HeldBack::PentPort)
    );
    let decider = Decider::new(allow(), allow(), classes, None);
    assert!(matches!(
        decider.known(&Request::Localhost(advisor)),
        Some(DecidedBy::Base(Decision::Deny))
    ));
}

#[test]
fn a_sensitive_access_names_its_exact_answer() {
    let chain = Decider::new(set(vec![]), set(vec![]), classes(), None);
    {
        let mut answers = chain.answers.lock().unwrap();
        answers.rules.rules.push(file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/.ssh")),
            Decision::Allow,
        ));
        answers.questions.push(QuestionId(3));
        answers.rules.rules.push(file(
            FileKind::Read,
            PathWidth::Exact(path("/home/u/.ssh/id_ed25519")),
            Decision::Allow,
        ));
        answers.questions.push(QuestionId(5));
    }
    assert_eq!(
        chain.known(&read("/home/u/.ssh/id_ed25519")),
        Some(DecidedBy::Answer {
            question: QuestionId(5),
            decision: Decision::Allow
        })
    );
    // A normal path names the wide answer.
    assert_eq!(
        chain.known(&read("/home/u/.ssh/known_hosts.d/x")),
        Some(DecidedBy::Answer {
            question: QuestionId(3),
            decision: Decision::Allow
        })
    );
}

/// The answers keep each question one time, and the cause of a
/// decision is the first answer that covers the access with that
/// decision. Many answers stay quick: no step is quadratic.
#[test]
fn many_answers_keep_each_question_once_and_name_the_cause() {
    let chain = Decider::new(set(vec![]), set(vec![]), classes(), None);
    let verdict = |id: u64, width: PathWidth, decision: Decision| Verdict {
        id: QuestionId(id),
        decision,
        target: Target::File {
            kind: FileKind::Read,
            width,
        },
        scope: Scope::Run,
        source: Source::Human,
    };
    let started = std::time::Instant::now();
    {
        let mut answers = chain.answers.lock().unwrap();
        answers.keep(&verdict(
            1,
            PathWidth::Subtree(path("/home/u/p")),
            Decision::Allow,
        ));
        answers.keep(&verdict(
            2,
            PathWidth::Exact(path("/home/u/p/x")),
            Decision::Deny,
        ));
        for id in 3..5_003 {
            let width = PathWidth::Exact(path(&format!("/home/u/many/{id}")));
            answers.keep(&verdict(id, width.clone(), Decision::Allow));
            // A verdict that comes again is no new answer.
            answers.keep(&verdict(id, width, Decision::Allow));
        }
        assert_eq!(answers.questions.len(), 5_002);
        assert_eq!(answers.rules.rules.len(), 5_002);
    }
    // The exact deny wins, and it is the cause.
    assert_eq!(
        chain.known(&read("/home/u/p/x")),
        Some(DecidedBy::Answer {
            question: QuestionId(2),
            decision: Decision::Deny
        })
    );
    assert_eq!(
        chain.known(&read("/home/u/p/y")),
        Some(DecidedBy::Answer {
            question: QuestionId(1),
            decision: Decision::Allow
        })
    );
    for id in (3..5_003).step_by(97) {
        assert_eq!(
            chain.known(&read(&format!("/home/u/many/{id}"))),
            Some(DecidedBy::Answer {
                question: QuestionId(id),
                decision: Decision::Allow
            })
        );
    }
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
}

/// A question of the supervisor gets a deny, not a panic, when the
/// runtime of `pent run` stops while the question waits.
#[test]
fn a_question_of_the_supervisor_ends_with_a_deny_when_the_runtime_stops() {
    use pent_sandbox::AccessDecider as _;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    // A pentd that takes the question and never answers.
    let (session, theirs) = runtime.block_on(async {
        let (ours, theirs) = UnixStream::pair().unwrap();
        (Session::over_stream(ours), theirs)
    });
    let sandbox = SandboxDecider {
        decider: std::sync::Arc::new(Decider::new(
            set(vec![]),
            set(vec![]),
            classes(),
            Some(session),
        )),
        runtime: runtime.handle().clone(),
        file_deadline: pent_rules::FILE_DEADLINE,
    };
    let worker = std::thread::spawn(move || {
        sandbox.decide(
            &Caller::named("cargo"),
            Request::UnixSocket(path("/run/x.sock")),
            Duration::from_secs(60),
        )
    });
    std::thread::sleep(Duration::from_millis(300));
    runtime.shutdown_timeout(Duration::from_secs(1));
    let decision = worker.join();
    drop(theirs);
    assert!(
        matches!(decision, Ok(Decision::Deny)),
        "the worker must end with a deny: {decision:?}"
    );
}

/// A deny answer of any width refuses a sensitive access at once and
/// names its question: the user refused it already.
#[test]
fn a_wide_deny_answer_decides_a_sensitive_access() {
    let chain = Decider::new(set(vec![]), set(vec![]), classes(), None);
    {
        let mut answers = chain.answers.lock().unwrap();
        answers.rules.rules.push(file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/.ssh")),
            Decision::Deny,
        ));
        answers.questions.push(QuestionId(7));
    }
    assert_eq!(
        chain.known(&read("/home/u/.ssh/id_ed25519")),
        Some(DecidedBy::Answer {
            question: QuestionId(7),
            decision: Decision::Deny
        })
    );
}

#[test]
fn only_an_exact_rule_allows_a_sensitive_access() {
    let key_file = "/home/u/.ssh/id_ed25519";
    let wide = set(vec![file(
        FileKind::Read,
        PathWidth::Subtree(path("/home/u/.ssh")),
        Decision::Allow,
    )]);
    let chain = Decider::new(set(vec![]), wide, classes(), None);
    assert_eq!(chain.known(&read(key_file)), None);
    // A normal path below the same subtree needs no exact rule.
    assert_eq!(
        chain.known(&read("/home/u/.ssh/known_hosts.d/x")),
        Some(DecidedBy::Rule(Decision::Allow))
    );
    let exact = set(vec![
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/.ssh")),
            Decision::Allow,
        ),
        file(
            FileKind::Read,
            PathWidth::Exact(path(key_file)),
            Decision::Allow,
        ),
    ]);
    let chain = Decider::new(set(vec![]), exact, classes(), None);
    assert_eq!(
        chain.known(&read(key_file)),
        Some(DecidedBy::Rule(Decision::Allow))
    );
    // A wide deny refuses a sensitive access.
    let deny = set(vec![file(
        FileKind::Read,
        PathWidth::Subtree(path("/home/u/.ssh")),
        Decision::Deny,
    )]);
    let chain = Decider::new(set(vec![]), deny, classes(), None);
    assert_eq!(
        chain.known(&read(key_file)),
        Some(DecidedBy::Rule(Decision::Deny))
    );
}

/// `-w` is an answer in advance for the whole workspace: list, read,
/// write and exec in its subtree, for this run only.
#[test]
fn the_workspace_flag_gives_each_kind_in_its_subtree() {
    let flags = FlagLists {
        workspace: Some(Path::new("/srv/ws")),
        read: &[],
        write: &[],
        execute: &[],
        allow: &[],
        unix_sockets: &[],
        localhost: &[],
    }
    .rules(key(), Path::new("/home/u"));
    let texts: Vec<String> = flags.rules.iter().map(|r| r.target.to_string()).collect();
    assert_eq!(
        texts,
        vec![
            "list /srv/ws/**",
            "read /srv/ws/**",
            "write /srv/ws/**",
            "exec /srv/ws/**",
        ]
    );
    let chain = Decider::new(flags, set(vec![]), classes(), None);
    assert_eq!(
        chain.known(&read("/srv/ws/src/main.rs")),
        Some(DecidedBy::Flag(Decision::Allow))
    );
    assert_eq!(chain.known(&read("/srv/other")), None);
}

/// A flag path that goes through a link gives a rule for each form, so
/// a request in either form finds the flag.
#[test]
fn a_flag_through_a_link_gives_both_forms() {
    let temp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(temp.path()).unwrap();
    std::fs::create_dir(root.join("real")).unwrap();
    std::os::unix::fs::symlink(root.join("real"), root.join("link")).unwrap();
    let read = [root.join("link")];
    let flags = FlagLists {
        workspace: Some(&root.join("link")),
        read: &read,
        write: &[],
        execute: &[],
        allow: &[],
        unix_sockets: &[],
        localhost: &[],
    }
    .rules(key(), &root);
    let texts: Vec<String> = flags.rules.iter().map(|r| r.target.to_string()).collect();
    for form in ["link", "real"] {
        let want = format!("read {}/**", root.join(form).display());
        assert_eq!(
            texts.iter().filter(|t| **t == want).count(),
            2,
            "{want}: {texts:?}"
        );
        let want = format!("write {}/**", root.join(form).display());
        assert!(texts.contains(&want), "{want}: {texts:?}");
    }
}

/// A flag over a sensitive location applies, with a warning; a flag
/// over the files of pent gets a note that they stay hidden.
#[test]
fn a_flag_over_a_guard_location_gives_a_warning() {
    let classes = Classes::new(
        Path::new("/home/u"),
        &[PathBuf::from("/home/u/.config/pent")],
    );
    let lines = |write: &[PathBuf]| {
        let flags = FlagLists {
            workspace: None,
            read: &[],
            write,
            execute: &[],
            allow: &[],
            unix_sockets: &[],
            localhost: &[],
        }
        .rules(key(), Path::new("/home/u"));
        flag_warnings(&flags, &classes)
    };
    let config = lines(&[PathBuf::from("/home/u/.config")]);
    assert_eq!(config.len(), 1, "{config:?}");
    assert!(config[0].contains("a sensitive location"), "{config:?}");
    let pent = lines(&[PathBuf::from("/home/u/.config/pent")]);
    assert_eq!(pent.len(), 1, "{pent:?}");
    assert!(pent[0].contains("stay hidden"), "{pent:?}");
    assert!(lines(&[PathBuf::from("/home/u/src/app")]).is_empty());
}

#[test]
fn the_flags_become_rules_of_the_flag_layer() {
    let read = [PathBuf::from("data"), PathBuf::from("/etc/x")];
    let allow = ["api.example.com".to_string(), "*.com".to_string()];
    let port = [NonZeroU16::new(8080).unwrap()];
    let flags = FlagLists {
        workspace: None,
        read: &read,
        write: &[],
        execute: &[],
        allow: &allow,
        unix_sockets: &[PathBuf::from("/run/y.sock")],
        localhost: &port,
    }
    .rules(key(), Path::new("/ws"));
    let texts: Vec<String> = flags.rules.iter().map(|r| r.target.to_string()).collect();
    // `*.com` covers a public suffix: it stays out of the chain.
    assert_eq!(
        texts,
        vec![
            "read /ws/data/**",
            "read /etc/x/**",
            "domain api.example.com",
            "unix-socket /run/y.sock",
            "localhost 8080",
        ]
    );
}

/// The list of refusals for the agent is only information: a full
/// list, far past its limit, changes no decision of the chain, and the
/// list counts the refusals that left it.
#[test]
fn a_full_list_of_refusals_changes_no_decision() {
    let rules = set(vec![
        rule(Target::Domain("a.org".parse().unwrap()), Decision::Allow),
        rule(Target::Domain("b.org".parse().unwrap()), Decision::Deny),
    ]);
    let chain = Decider::new(set(vec![]), rules, classes(), None);
    let probes = [
        domain("a.org"),
        domain("b.org"),
        domain("c.org"),
        read("/home/u/x"),
        read("/home/u/.config/pent/pent.toml"),
    ];
    let before: Vec<Option<DecidedBy>> = probes.iter().map(|r| chain.known(r)).collect();
    let total = crate::agent::MAX_DENIALS * 2;
    for i in 0..total {
        chain.report(
            "cat",
            read(&format!("/home/u/{i}")),
            DecidedBy::Base(Decision::Deny),
        );
    }
    // The refusals of the probes themselves go into the list too.
    for probe in &probes {
        chain.report("cat", probe.clone(), DecidedBy::Base(Decision::Deny));
    }
    let after: Vec<Option<DecidedBy>> = probes.iter().map(|r| chain.known(r)).collect();
    assert_eq!(before, after);
    let (list, dropped) = chain.agent_denials();
    assert_eq!(list.len(), crate::agent::MAX_DENIALS);
    let added = u64::try_from(total + probes.len()).unwrap();
    let kept = u64::try_from(list.len()).unwrap();
    assert_eq!(dropped, added - kept);
}

/// A program may make a missing `~/.config` or `~/.local/share`: the
/// directory holds a directory of pent, but its write is not hidden,
/// so a flag allows it and else a question asks. The files of pent
/// below it stay hidden.
#[test]
fn a_missing_parent_of_a_directory_of_pent_can_be_made() {
    let write = |p: &str| Request::File {
        kind: FileKind::Write,
        path: path(p),
    };
    let flags = set(vec![file(
        FileKind::Write,
        PathWidth::Subtree(path("/home/u")),
        Decision::Allow,
    )]);
    let chain = Decider::new(flags, set(vec![]), classes(), None);
    for dir in ["/home/u/.config", "/home/u/.local", "/home/u/.local/share"] {
        assert_eq!(
            chain.known(&write(dir)),
            Some(DecidedBy::Flag(Decision::Allow)),
            "{dir}"
        );
    }
    assert_eq!(
        chain.known(&write("/home/u/.config/pent/rules/x.toml")),
        Some(DecidedBy::Hidden)
    );
    let none = Decider::new(set(vec![]), set(vec![]), classes(), None);
    assert_eq!(none.known(&write("/home/u/.config")), None, "a question");
}

#[test]
fn the_chain_asks_the_pent_class_then_the_flags_then_the_rules() {
    let flags = set(vec![
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u")),
            Decision::Allow,
        ),
        rule(Target::Domain("a.org".parse().unwrap()), Decision::Allow),
    ]);
    let rules = set(vec![
        rule(Target::Domain("a.org".parse().unwrap()), Decision::Deny),
        rule(Target::Domain("b.org".parse().unwrap()), Decision::Deny),
    ]);
    let chain = Decider::new(flags, rules, classes(), None);
    assert_eq!(
        chain.known(&read("/home/u/.local/state/pent/rules/cargo.toml")),
        Some(DecidedBy::Hidden)
    );
    assert_eq!(
        chain.known(&Request::UnixSocket(path("/home/u/.config/pent/x.sock"))),
        Some(DecidedBy::Base(Decision::Deny))
    );
    assert_eq!(
        chain.known(&read("/home/u/a.txt")),
        Some(DecidedBy::Flag(Decision::Allow))
    );
    assert_eq!(
        chain.known(&domain("a.org")),
        Some(DecidedBy::Flag(Decision::Allow))
    );
    assert_eq!(
        chain.known(&domain("b.org")),
        Some(DecidedBy::Rule(Decision::Deny))
    );
    assert_eq!(chain.known(&domain("c.org")), None);
}

#[tokio::test]
async fn without_pentd_an_open_access_is_a_refusal_of_the_base() {
    let chain = Decider::new(set(vec![]), set(vec![]), classes(), None);
    assert_eq!(
        chain
            .decide(
                &Caller::named("curl"),
                domain("c.org"),
                pent_rules::PROXY_DEADLINE
            )
            .await,
        DecidedBy::Base(Decision::Deny)
    );
}

/// A fake pentd: it numbers each ask, answers it with `answer`, and
/// sends each event that it gets to the returned channel.
fn fake_pentd(
    stream: UnixStream,
    answer: Option<(Decision, Target, Scope)>,
) -> (
    mpsc::UnboundedReceiver<Message>,
    tokio::task::JoinHandle<()>,
) {
    let (seen, rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        let (read, mut write) = stream.into_split();
        let mut lines = BufReader::new(read).lines();
        let mut next = 10;
        while let Ok(Some(line)) = lines.next_line().await {
            let Ok(message) = Message::decode_line(&line) else {
                continue;
            };
            // The receiver can be gone when the test ended.
            let _ = seen.send(message.clone());
            let Message::Ask(ask) = message else {
                continue;
            };
            let id = pent_rules::QuestionId(next);
            next += 1;
            let mut out = vec![Message::Question(Question { id, ask })];
            if let Some((decision, target, scope)) = answer.clone() {
                out.push(Message::Verdict(Verdict {
                    id,
                    decision,
                    target,
                    scope,
                    source: Source::Human,
                }));
            }
            for m in out {
                if write
                    .write_all(m.encode_line().unwrap().as_bytes())
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
    });
    (rx, task)
}

#[test]
fn the_history_of_a_program_survives_a_flood_of_another() {
    let mut recent = Recent::default();
    recent.record("cargo", &read("/home/u/a"), Decision::Allow);
    for i in 0..1000 {
        recent.record("rustc", &read(&format!("/home/u/r{i}")), Decision::Allow);
    }
    // A repeat of the newest decision adds nothing.
    recent.record("cargo", &read("/home/u/a"), Decision::Allow);
    assert_eq!(recent.of("cargo").len(), 1);
    let rustc = recent.of("rustc");
    assert_eq!(rustc.len(), pent_rules::MAX_EARLIER);
    assert_eq!(
        rustc.last().map(|e| e.request.clone()),
        Some(read("/home/u/r999"))
    );
    // Above the limit of programs, the program with the oldest last
    // decision goes: cargo stays busy, so rustc goes.
    for i in 0..MAX_PROGRAMS.saturating_sub(1) {
        recent.record(&format!("p{i}"), &read("/home/u/a"), Decision::Deny);
        recent.record("cargo", &read(&format!("/home/u/c{i}")), Decision::Allow);
    }
    assert!(recent.of("rustc").is_empty());
    assert!(!recent.of("cargo").is_empty());
    assert_eq!(recent.by_program.len(), MAX_PROGRAMS);
    assert_eq!(recent.order.len(), MAX_PROGRAMS);
}

#[test]
fn only_the_first_question_of_a_waiting_request_reads_its_facts() {
    let chain = Decider::new(set(vec![]), set(vec![]), classes(), None);
    chain
        .recent
        .lock()
        .unwrap()
        .record("cargo", &read("/home/u/x"), Decision::Allow);
    let caller = Caller::named("cargo");
    let request = read("/home/u/y");
    let (first, mark) = chain.context_of(&caller, &request, Class::Normal);
    assert!(!first.is_empty() && mark.is_some());
    // While the first question waits, a second one has no facts.
    let (second, none) = chain.context_of(&caller, &request, Class::Normal);
    assert!(second.is_empty() && none.is_none());
    drop(mark);
    let (again, mark) = chain.context_of(&caller, &request, Class::Normal);
    assert!(!again.is_empty());
    drop(mark);
    // pentd refuses an access of the pent class: no facts.
    let (pent, _mark) = chain.context_of(&caller, &read("/home/u/z"), Class::Pent);
    assert!(pent.is_empty());
}

/// The context of a question holds the earlier accesses of the same
/// program in the run, the newest last, and no access of another
/// program.
#[tokio::test]
async fn a_question_has_the_earlier_accesses_of_its_program() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let (mut seen, _task) = fake_pentd(theirs, None);
    let session = Session::over_stream(ours);
    let chain = Decider::new(set(vec![]), set(vec![]), classes(), Some(session));
    let fs = |name: &str, path: &str, outcome: Outcome| WatchEvent::Fs {
        op: FsOp::Read,
        path: PathBuf::from(path),
        process: ProcessInfo {
            pid: 3,
            name: name.to_string(),
        },
        outcome,
    };
    chain.report_watch(&fs("cargo", "/home/u/.cargo/config.toml", Outcome::Allowed));
    chain.report_watch(&fs("rustc", "/home/u/src/lib.rs", Outcome::Allowed));
    chain.report_watch(&fs("cargo", "/home/u/.ssh/id", Outcome::Denied));
    let decided = chain
        .decide(
            &Caller::named("cargo"),
            read("/home/u/.cargo/registry/x"),
            Duration::from_millis(100),
        )
        .await;
    assert!(decided.is_refusal(), "{decided:?}");
    chain.flush().await;
    drop(chain);
    let mut context = None;
    while let Some(message) = seen.recv().await {
        if let Message::Ask(ask) = message {
            context = Some(ask.context);
        }
    }
    let Some(context) = context else {
        panic!("pentd got no ask");
    };
    let earlier: Vec<(Request, Decision)> = context
        .earlier()
        .iter()
        .map(|e| (e.request.clone(), e.decision))
        .collect();
    assert_eq!(
        earlier,
        vec![
            (read("/home/u/.cargo/config.toml"), Decision::Allow),
            (read("/home/u/.ssh/id"), Decision::Deny),
        ]
    );
    // A caller with no process has no chain.
    assert!(context.chain().is_empty() && context.cwd().is_none());
}

#[tokio::test]
async fn an_answer_decides_and_covers_the_rest_of_its_width() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let wide = Target::Domain("**.example.com".parse().unwrap());
    let (mut seen, _task) = fake_pentd(theirs, Some((Decision::Allow, wide, Scope::Run)));
    let session = Session::over_stream(ours);
    let chain = Decider::new(set(vec![]), set(vec![]), classes(), Some(session));
    let first = chain
        .decide(
            &Caller::named("curl"),
            domain("api.example.com"),
            pent_rules::PROXY_DEADLINE,
        )
        .await;
    let answer = DecidedBy::Answer {
        question: pent_rules::QuestionId(10),
        decision: Decision::Allow,
    };
    assert_eq!(first, answer);
    // The same width needs no new question.
    let second = chain
        .decide(
            &Caller::named("curl"),
            domain("cdn.example.com"),
            pent_rules::PROXY_DEADLINE,
        )
        .await;
    assert_eq!(second, answer);
    // The hook sends no event: the proxy sends one for each
    // connection, and it takes the cause of the hook.
    let dns = |name: &str| WatchEvent::Dns {
        name: name.to_string(),
        qtype: "A".to_string(),
        outcome: Outcome::Allowed,
    };
    chain.report_watch(&dns("api.example.com"));
    chain.report_watch(&dns("cdn.example.com"));
    chain.flush().await;
    drop(chain);
    let mut asks = 0;
    let mut events = Vec::new();
    while let Some(message) = seen.recv().await {
        match message {
            Message::Ask(ask) => {
                asks += 1;
                assert_eq!(ask.key, key());
                assert_eq!(ask.program, "curl");
            }
            Message::Event(event) => events.push(event),
            other => panic!("pentd must not get {other:?}"),
        }
    }
    assert_eq!(asks, 1);
    let got: Vec<(Request, DecidedBy)> = events
        .into_iter()
        .map(|e| (e.request, e.decided_by))
        .collect();
    assert_eq!(
        got,
        vec![
            (domain("api.example.com"), answer),
            (domain("cdn.example.com"), answer),
        ]
    );
}

#[tokio::test]
async fn a_deadline_names_its_question() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let (mut seen, _task) = fake_pentd(theirs, None);
    let session = Session::over_stream(ours);
    let chain = Decider::new(set(vec![]), set(vec![]), classes(), Some(session));
    let deadline = DecidedBy::Deadline {
        question: pent_rules::QuestionId(10),
    };
    assert_eq!(
        chain
            .decide(
                &Caller::named("curl"),
                domain("slow.org"),
                Duration::from_millis(300)
            )
            .await,
        deadline
    );
    // No answer came, so the next access asks again.
    assert_eq!(chain.known(&domain("slow.org")), None);
    // The refusal of the proxy names the question. A second refusal
    // with no hook decision names the base.
    let refused = WatchEvent::Dns {
        name: "slow.org".to_string(),
        qtype: "A".to_string(),
        outcome: Outcome::Denied,
    };
    chain.report_watch(&refused);
    chain.report_watch(&refused);
    chain.flush().await;
    drop(chain);
    let mut causes = Vec::new();
    while let Some(message) = seen.recv().await {
        if let Message::Event(e) = message {
            causes.push(e.decided_by);
        }
    }
    assert_eq!(causes, vec![deadline, DecidedBy::Base(Decision::Deny)]);
}

/// The verdict of a question comes after the deadline of its access
/// (as at the 4 s of DNS). The next access of the same width gets the
/// answer, and pentd gets no new question.
#[tokio::test]
async fn a_late_answer_applies_to_the_next_access() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let (read, mut write) = theirs.into_split();
    let asks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = std::sync::Arc::clone(&asks);
    tokio::spawn(async move {
        let mut lines = BufReader::new(read).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let Ok(Message::Ask(ask)) = Message::decode_line(&line) else {
                continue;
            };
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let id = QuestionId(7);
            let numbered = Message::Question(Question { id, ask });
            let line = numbered.encode_line().unwrap();
            write.write_all(line.as_bytes()).await.unwrap();
            // The human answers after the deadline of the access.
            tokio::time::sleep(Duration::from_millis(400)).await;
            let verdict = Message::Verdict(Verdict {
                id,
                decision: Decision::Allow,
                target: Target::Domain("**.late.example".parse().unwrap()),
                scope: Scope::Run,
                source: Source::Human,
            });
            write
                .write_all(verdict.encode_line().unwrap().as_bytes())
                .await
                .unwrap();
        }
    });
    let session = Session::over_stream(ours);
    let chain = Decider::new(set(vec![]), set(vec![]), classes(), Some(session));
    assert_eq!(
        chain
            .decide(
                &Caller::named("dig"),
                domain("a.late.example"),
                Duration::from_millis(100)
            )
            .await,
        DecidedBy::Deadline {
            question: QuestionId(7)
        }
    );
    tokio::time::sleep(Duration::from_millis(700)).await;
    let answer = DecidedBy::Answer {
        question: QuestionId(7),
        decision: Decision::Allow,
    };
    assert_eq!(
        chain
            .decide(
                &Caller::named("dig"),
                domain("b.late.example"),
                Duration::from_millis(100)
            )
            .await,
        answer
    );
    assert_eq!(asks.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// A hook decision that waits longer than its life has no event any
/// more, so a later event does not take its cause.
#[test]
fn an_old_hook_decision_names_no_later_event() {
    let chain = Decider::new(set(vec![]), set(vec![]), classes(), None);
    let deadline = DecidedBy::Deadline {
        question: QuestionId(4),
    };
    let old = std::time::Instant::now()
        .checked_sub(HOOKED_LIFE + Duration::from_secs(1))
        .unwrap();
    chain.hooked.lock().unwrap().push_back(Hooked {
        request: domain("b.example"),
        decided_by: deadline,
        at: old,
    });
    assert_eq!(
        chain.take_hooked(&domain("b.example"), Decision::Deny),
        None
    );
    assert!(chain.hooked.lock().unwrap().is_empty());
    chain.hooked.lock().unwrap().push_back(Hooked {
        request: domain("b.example"),
        decided_by: deadline,
        at: std::time::Instant::now(),
    });
    assert_eq!(
        chain.take_hooked(&domain("b.example"), Decision::Deny),
        Some(deadline)
    );
}

#[tokio::test]
async fn a_static_event_names_its_cause() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let (mut seen, _task) = fake_pentd(theirs, None);
    let session = Session::over_stream(ours);
    let rules = set(vec![
        rule(Target::Domain("bad.org".parse().unwrap()), Decision::Deny),
        rule(Target::Domain("good.org".parse().unwrap()), Decision::Allow),
    ]);
    let chain = Decider::new(set(vec![]), rules, classes(), Some(session));
    let dns = |name: &str, outcome| WatchEvent::Dns {
        name: name.to_string(),
        qtype: "A".to_string(),
        outcome,
    };
    let connect = |host: &str, outcome| WatchEvent::Connect {
        host: host.to_string(),
        port: 5432,
        protocol: NetProtocol::Socks5,
        outcome,
    };
    let process = ProcessInfo {
        pid: 3,
        name: "cat".to_string(),
    };
    for event in [
        dns("bad.org", Outcome::Denied),
        dns("good.org", Outcome::Allowed),
        dns("new.org", Outcome::Denied),
        // The rule allows it, but a static layer refused it.
        dns("good.org", Outcome::Denied),
        // An address is not a request: no event.
        connect("10.0.0.1", Outcome::Denied),
        connect("127.0.0.1", Outcome::Denied),
        WatchEvent::Fs {
            op: FsOp::Create,
            path: PathBuf::from("/srv/out"),
            process: process.clone(),
            outcome: Outcome::Denied,
        },
        // An abstract socket is not a request: no event.
        WatchEvent::UnixConnect {
            target: "@bus".to_string(),
            process,
            outcome: Outcome::Denied,
        },
    ] {
        chain.report_watch(&event);
    }
    chain.flush().await;
    drop(chain);
    let mut got = Vec::new();
    while let Some(message) = seen.recv().await {
        if let Message::Event(e) = message {
            got.push((e.program, e.request, e.decided_by));
        }
    }
    let port = NonZeroU16::new(5432).unwrap();
    let deny = DecidedBy::Base(Decision::Deny);
    assert_eq!(
        got,
        vec![
            (
                "cargo".into(),
                domain("bad.org"),
                DecidedBy::Rule(Decision::Deny)
            ),
            (
                "cargo".into(),
                domain("good.org"),
                DecidedBy::Rule(Decision::Allow)
            ),
            ("cargo".into(), domain("new.org"), deny),
            ("cargo".into(), domain("good.org"), deny),
            ("cargo".into(), Request::Localhost(port), deny),
            (
                "cat".into(),
                Request::File {
                    kind: FileKind::Write,
                    path: path("/srv/out")
                },
                deny
            ),
        ]
    );
}
