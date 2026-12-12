use pent_rules::{Class, Message, Scope, Sensitive, SessionId, SessionInfo};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use super::super::model::tests::read;
use super::super::model::{Key, KeyRules, PolicyFile};
use super::*;

/// The text of the screen after a draw of `model`, one row on each line.
fn screen(model: &Model, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|f| draw(f, model)).unwrap();
    let buffer = terminal.backend().buffer().clone();
    let mut text = String::new();
    for y in 0..buffer.area.height {
        for x in 0..buffer.area.width {
            text.push_str(buffer[(x, y)].symbol());
        }
        text.push('\n');
    }
    text
}

#[test]
fn the_questions_show_by_key_with_the_menu_of_the_selected_one() {
    let mut model = Model::default();
    model.apply(Message::Session(SessionInfo {
        workspace: None,
        id: SessionId(1),
        key: "claude".parse().unwrap(),
        command: vec!["claude".into(), "\u{1b}[2J".into()],
        live: true,
        layers: Vec::new(),
    }));
    model.apply(Message::Question(read(1, "claude", "/h/r/a", "/h/r")));
    let mut sensitive = read(2, "psql", "/h/.ssh/id", "/h/.ssh");
    sensitive.ask.class = Class::Sensitive(Sensitive::Credential);
    sensitive.ask.menu.truncate(1);
    model.apply(Message::Question(sensitive));
    model.key(Key::Right);
    let text = screen(&model, 100, 24);
    assert!(text.contains("Requests (2)"), "{text}");
    assert!(text.contains("claude"), "{text}");
    assert!(text.contains("▸ 222223  read   /h/r/a"), "{text}");
    assert!(
        text.contains("  222224  read   /h/.ssh/id  ⚠ a credential file"),
        "{text}"
    );
    assert!(text.contains("width  ( ) 0 read /h/r/a"), "{text}");
    assert!(text.contains("       (•) 1 read /h/r/**"), "{text}");
    assert!(text.contains("scope  [this run]  remember"), "{text}");
    assert!(
        text.contains("resolves: allow 1, deny 1 of the waiting requests of claude"),
        "{text}"
    );
    // The command line of the session is escaped.
    assert!(text.contains("(claude \\u{1b}[2J)"), "{text}");
    assert!(!text.contains('\u{1b}'), "{text}");
}

#[test]
fn a_group_shows_its_title_and_its_questions_below_it() {
    let mut model = Model::default();
    model.apply(Message::Question(read(1, "cargo", "/h/r/a", "/h/r")));
    model.apply(Message::Question(read(2, "cargo", "/h/r/b", "/h/r")));
    let text = screen(&model, 100, 24);
    assert!(text.contains("▾ tree: read /h/r/** · 2 requests"), "{text}");
    assert!(text.contains("222223  read   /h/r/a"), "{text}");
    assert!(text.contains("222224  read   /h/r/b"), "{text}");
    assert!(
        text.contains("group: tree: read /h/r/**; A allows, D denies 2 waiting requests"),
        "{text}"
    );
}

#[test]
fn remember_here_names_the_workspace_of_the_run() {
    let mut model = Model::default();
    model.apply(Message::Session(SessionInfo {
        id: SessionId(1),
        key: "cargo".parse().unwrap(),
        command: vec!["cargo".into()],
        live: true,
        workspace: Some(pent_rules::RulePath::new("/srv/app").unwrap()),
        layers: Vec::new(),
    }));
    model.apply(Message::Question(read(1, "cargo", "/h/r/a", "/h/r")));
    model.key(Key::Char('s'));
    model.key(Key::Char('s'));
    let text = screen(&model, 100, 24);
    assert!(
        text.contains("scope   this run   remember  [remember here]"),
        "{text}"
    );
    assert!(
        text.contains("here   the rule holds only in /srv/app"),
        "{text}"
    );
    // The third press goes back to this run.
    model.key(Key::Char('s'));
    assert_eq!(model.scope(), Scope::Run);
    // A run with no workspace: pentd keeps no rule, and the screen
    // says so.
    let mut model = Model::default();
    model.apply(Message::Question(read(1, "cargo", "/h/r/a", "/h/r")));
    model.key(Key::Char('s'));
    model.key(Key::Char('s'));
    let text = screen(&model, 100, 24);
    assert!(
        text.contains("here   the run has no workspace: pentd keeps no rule"),
        "{text}"
    );
}

#[test]
fn a_sensitive_question_shows_its_warning_in_the_details() {
    let mut model = Model::default();
    let mut q = read(2, "psql", "/h/.ssh/id", "/h/.ssh");
    q.ask.class = Class::Sensitive(Sensitive::Credential);
    q.ask.menu.truncate(1);
    model.apply(Message::Question(q));
    let text = screen(&model, 100, 24);
    assert!(
        text.contains("warning: a credential file; only the exact target, and only you can answer"),
        "{text}"
    );
}

#[test]
fn the_details_show_the_facts_of_the_question_as_untrusted_text() {
    let mut model = Model::default();
    model.set_home(Some("/h".into()));
    let mut q = read(5, "cargo", "/h/.cargo/registry/x", "/h/.cargo/registry");
    q.ask.context = pent_rules::Context::new(
        vec![pent_rules::ProcessFacts {
            name: "cargo".into(),
            exe: None,
            command: vec!["cargo".into(), "build\u{1b}[2J".into()],
        }],
        Some("/h/app".into()),
        Vec::new(),
    );
    model.apply(Message::Question(q));
    let text = screen(&model, 100, 30);
    assert!(
        text.contains("place: the package cache of cargo (Rust)"),
        "{text}"
    );
    assert!(
        text.contains("process: \"cargo\" \"build\\u{1b}[2J\""),
        "{text}"
    );
    assert!(text.contains("directory: \"/h/app\""), "{text}");
    assert!(!text.contains('\u{1b}'), "{text}");
}

#[test]
fn a_justification_of_the_agent_shows_its_reason_as_untrusted_text() {
    let mut model = Model::default();
    model.apply(Message::Question(read(3, "claude", "/h/r/a", "/h/r")));
    let reason = pent_rules::AgentReason::try_from("needs it \u{1b}[31m".to_string()).unwrap();
    model.apply(Message::Justify(pent_rules::Justify {
        id: pent_rules::QuestionId(3),
        reason,
    }));
    let text = screen(&model, 100, 24);
    assert!(text.contains("the agent asks you"), "{text}");
    assert!(
        text.contains("the agent says (untrusted): needs it"),
        "{text}"
    );
    assert!(!text.contains('\u{1b}'), "{text}");
    // A justification of a question that is not on the screen changes nothing.
    model.apply(Message::Justify(pent_rules::Justify {
        id: pent_rules::QuestionId(9),
        reason: pent_rules::AgentReason::try_from("x".to_string()).unwrap(),
    }));
    assert!(model.reason(pent_rules::QuestionId(9)).is_none());
}

#[test]
fn the_events_tab_names_each_loss_and_escapes_the_program() {
    let mut model = Model::default();
    model.apply(Message::Event(pent_rules::Event {
        session: SessionId(1),
        time: pent_rules::Timestamp(1_795_348_800_000),
        program: "evil\u{7}".into(),
        request: pent_rules::Request::Localhost(std::num::NonZeroU16::MIN),
        decided_by: pent_rules::DecidedBy::Hidden,
        cause: None,
    }));
    model.apply(Message::EventsDropped(pent_rules::EventsDropped {
        count: 9,
    }));
    model.key(Key::Tab);
    let text = screen(&model, 120, 12);
    assert!(
        text.contains("pentd dropped 9 events for this screen"),
        "{text}"
    );
    assert!(text.contains("deny   localhost 1  by evil\\u{7}"), "{text}");
    assert!(!text.contains('\u{7}'), "{text}");
    // A policy refusal names its layer and its line.
    model.apply(Message::Event(pent_rules::Event {
        session: SessionId(1),
        time: pent_rules::Timestamp(1_795_348_800_000),
        program: "cat".into(),
        request: pent_rules::Request::Localhost(std::num::NonZeroU16::MIN),
        decided_by: pent_rules::DecidedBy::Rule(pent_rules::Decision::Deny),
        cause: Some(pent_rules::PolicyCause {
            layer: pent_rules::LayerName::Project(pent_rules::RulePath::new("/p/app").unwrap()),
            line: pent_rules::CauseLine::Only(pent_rules::Area::Localhost),
        }),
    }));
    let text = screen(&model, 140, 12);
    assert!(
        text.contains("(/p/app/.pent.toml: outside the only list of localhost)"),
        "{text}"
    );
}

#[test]
fn the_rules_tab_shows_the_rules_of_the_selected_key() {
    let mut model = Model::default();
    model.key(Key::Tab);
    model.key(Key::Tab);
    model.set_rules(
        vec![KeyRules {
            key: "cargo".parse().unwrap(),
            rules: Ok(vec![pent_rules::Rule {
                target: pent_rules::Target::Localhost(std::num::NonZeroU16::MIN),
                decision: pent_rules::Decision::Deny,
                workspace: None,
            }]),
        }],
        vec![PolicyFile {
            name: "/p/app/.pent.toml (signed by me)".into(),
            lines: Ok(vec!["refuse reads of /p/app/.env\u{1b}".into()]),
        }],
    );
    let text = screen(&model, 120, 12);
    assert!(text.contains("cargo            1 rule"), "{text}");
    assert!(text.contains("  1  deny   localhost 1"), "{text}");
    assert!(text.contains("Policies"), "{text}");
    assert!(text.contains("/p/app/.pent.toml"), "{text}");
    // The policy file in plain words, escaped.
    model.key(Key::Down);
    let text = screen(&model, 120, 12);
    assert!(
        text.contains("refuse reads of /p/app/.env\\u{1b}"),
        "{text}"
    );
}

#[test]
fn a_small_terminal_does_not_panic() {
    let mut model = Model::default();
    for i in 0..50 {
        model.apply(Message::Question(read(
            i,
            "cargo",
            &format!("/h/r/{i}"),
            "/h/r",
        )));
    }
    for _ in 0..40 {
        model.key(Key::Down);
    }
    for (w, h) in [(1, 1), (10, 3), (40, 8), (200, 60)] {
        // The text does not matter here: only that the draw ends.
        let _ = screen(&model, w, h);
    }
}

/// A wide terminal shows the details at the right of the list.
#[test]
fn a_wide_terminal_shows_the_details_beside_the_list() {
    let mut model = Model::default();
    model.apply(Message::Question(read(1, "cargo", "/h/r/a", "/h/r")));
    let text = screen(&model, 140, 20);
    let row = text
        .lines()
        .find(|l| l.contains(" Waiting "))
        .unwrap_or_default();
    assert!(row.contains(" Request 222223 "), "{text}");
    assert!(text.contains("cargo wants to read /h/r/a"), "{text}");
}

#[test]
fn a_project_policy_shows_in_place_of_the_requests_with_its_removals_in_red() {
    let mut model = Model::default();
    model.apply(Message::Question(read(1, "claude", "/h/r/a", "/h/r")));
    model.apply(Message::PolicyQuestion(pent_rules::PolicyQuestion {
        id: pent_rules::QuestionId(9),
        session: SessionId(1),
        key: "cargo".parse().unwrap(),
        ask: pent_rules::PolicyAsk {
            folder: pent_rules::RulePath::new("/h/app").unwrap(),
            text: "version = 2\n[files]\ndeny.read = [\"./\\u001b[2J\"]\n".into(),
            verified: Some("version = 2\n[network]\ndefault = \"deny\"\n".into()),
            problem: "the file changed".into(),
        },
    }));
    let text = screen(&model, 110, 30);
    assert!(text.contains("Requests (2)"), "{text}");
    assert!(text.contains("/h/app/.pent.toml"), "{text}");
    assert!(!text.contains("/h/r/a"), "{text}");
    assert!(!text.contains('\u{1b}'), "{text}");
    assert!(text.contains("REMOVES a restriction"), "{text}");
    assert!(text.contains("S sign"), "{text}");
}

#[test]
fn the_details_of_a_request_name_the_layers_of_its_run() {
    use pent_rules::{Area, LayerInfo, LayerName, PolicyVerdict, SignedBy, Target};
    let mut model = Model::default();
    model.apply(Message::Session(SessionInfo {
        workspace: None,
        id: SessionId(1),
        key: "cargo".parse().unwrap(),
        command: vec!["cargo".into()],
        live: true,
        layers: vec![
            LayerInfo {
                layer: LayerName::Global,
                signed: None,
                defaults: vec![(Area::Files, PolicyVerdict::Ask)],
                only: vec![],
            },
            LayerInfo {
                layer: LayerName::Project(pent_rules::RulePath::new("/p/app").unwrap()),
                signed: Some(SignedBy {
                    signer: "me\u{1b}".into(),
                    time: 1_795_348_800,
                }),
                defaults: vec![],
                only: vec![(
                    Area::Network,
                    vec![Target::Domain("crates.io".parse().unwrap())],
                )],
            },
        ],
    }));
    model.apply(Message::Question(read(1, "cargo", "/h/r/a", "/h/r")));
    let text = screen(&model, 200, 30);
    assert!(
        text.contains("policy  global (files: ask) · /p/app/.pent.toml (signed by me"),
        "{text}"
    );
    assert!(text.contains("network: only"), "{text}");
    assert!(text.contains("crates.io)"), "{text}");
    assert!(!text.contains('\u{1b}'), "{text}");
}
