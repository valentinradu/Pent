//! The tests of the end of an answer: the order of `rule_not_kept` and the
//! verdicts, and the end of an answer whose question went.

use super::super::answer::{answer_end, AnswerEnd};
use super::*;

#[tokio::test]
async fn a_watcher_that_answers_gets_rule_not_kept_before_the_verdicts() {
    let state = tempfile::tempdir().unwrap();
    let dirs = pent_settings::PentDirs::from_vars(
        None,
        Some(state.path().into()),
        Some(state.path().into()),
    )
    .unwrap();
    std::fs::create_dir_all(dirs.rules_dir()).unwrap();
    std::fs::write(dirs.rules_dir().join("cargo.toml"), "not toml [").unwrap();
    let hub = hub_with(Some(RuleStore::new(&dirs)));
    let (_role, _session, id) = ask_port(&hub, 5432).await;
    let (monitor, mut rx, _c) = Outbox::new();
    let mut role = Role::Client;
    hub.handle(&mut role, &monitor, Message::Watch).await;
    drain(&mut rx);
    let answer = Answer {
        id,
        decision: Decision::Allow,
        width: MenuIndex(0),
        scope: Scope::Remember,
        source: Source::Human,
    };
    hub.handle(&mut role, &monitor, Message::Answer(answer))
        .await;
    let all: Vec<Message> = drain(&mut rx).into_iter().flatten().collect();
    assert!(
        matches!(
            &all[..],
            [Message::Rejected(r), Message::Verdict(v)]
                if r.reason == RejectReason::RuleNotKept && v.id == id && v.scope == Scope::Run
        ),
        "{all:?}"
    );
}

fn verdict(id: u64) -> (SessionId, Verdict) {
    (
        SessionId(0),
        Verdict {
            id: QuestionId(id),
            decision: Decision::Allow,
            target: Target::Localhost(NonZeroU16::MIN),
            scope: Scope::Run,
            source: Source::Human,
        },
    )
}

#[test]
fn the_client_gets_an_end_when_its_question_went_or_its_rule_was_not_kept() {
    use Scope::{Remember, Run};
    let id = QuestionId(1);
    let with = [verdict(0), verdict(1)];
    let without = [verdict(0)];
    assert_eq!(answer_end(id, &with, Run, Run), AnswerEnd::Verdicts);
    assert_eq!(
        answer_end(id, &with, Remember, Remember),
        AnswerEnd::Verdicts
    );
    assert_eq!(answer_end(id, &with, Remember, Run), AnswerEnd::NotKept);
    assert_eq!(
        answer_end(id, &without, Remember, Remember),
        AnswerEnd::GoneButKept
    );
    assert_eq!(answer_end(id, &without, Remember, Run), AnswerEnd::Gone);
    assert_eq!(answer_end(id, &without, Run, Run), AnswerEnd::Gone);
    assert_eq!(answer_end(id, &[], Run, Run), AnswerEnd::Gone);
}
