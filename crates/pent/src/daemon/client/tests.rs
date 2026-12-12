use pent_rules::{
    Class, Deadline, Decision, Event, Question, RejectReason, Rejected, Request, Scope, SessionId,
    Source, Target, Timestamp, MAX_DEADLINE,
};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

use super::waiting::Waiting;
use super::*;

fn ask(deadline: Option<Duration>) -> Ask {
    let port = std::num::NonZeroU16::new(5432).unwrap();
    Ask {
        session: SessionId(0),
        key: "cargo".parse().unwrap(),
        program: "psql".into(),
        context: pent_rules::Context::default(),
        request: Request::Localhost(port),
        class: Class::Normal,
        menu: vec![Target::Localhost(port)],
        asked: Timestamp(0),
        deadline: deadline.map(|d| Deadline::new(d).unwrap()),
    }
}

fn verdict(id: u64) -> Verdict {
    Verdict {
        id: QuestionId(id),
        decision: Decision::Allow,
        target: Target::Localhost(std::num::NonZeroU16::new(5432).unwrap()),
        scope: Scope::Run,
        source: Source::Human,
    }
}

/// A fake pentd on the other end of a pair: it gives each ask the next
/// number, and then does what `reply` says.
async fn fake_pentd<F>(stream: UnixStream, reply: F)
where
    F: Fn(Question) -> Vec<Message>,
{
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    let mut next = 0;
    while let Ok(Some(line)) = lines.next_line().await {
        let Ok(Message::Ask(ask)) = Message::decode_line(&line) else {
            continue;
        };
        let question = Question {
            id: QuestionId(next),
            ask,
        };
        next += 1;
        for message in reply(question) {
            let line = message.encode_line().unwrap();
            if write.write_all(line.as_bytes()).await.is_err() {
                return;
            }
        }
    }
}

// The paused clock moves to the next timer when the runtime is idle,
// also while socket data is on its way. Thus only this test, where
// pentd never answers, uses it; the other tests use the real clock.
#[tokio::test(start_paused = true)]
async fn each_deadline_gives_a_refusal_at_its_time_and_not_before() {
    for deadline in [
        Duration::from_millis(300),
        Duration::from_secs(20),
        MAX_DEADLINE,
    ] {
        let (ours, theirs) = UnixStream::pair().unwrap();
        // pentd numbers the question and never answers.
        tokio::spawn(fake_pentd(theirs, |q| vec![Message::Question(q)]));
        let session = Session::over_stream(ours);
        let start = tokio::time::Instant::now();
        // The paused clock can pass the deadline before the number
        // arrives; the next test checks the number.
        assert!(matches!(
            session.ask(ask(Some(deadline))).await,
            Outcome::Deadline(_)
        ));
        assert_eq!(start.elapsed(), deadline, "{deadline:?}");
    }
}

/// A question has no deadline: with no answer, the ask still waits after
/// a day. (The paused clock jumps to each timer.)
#[tokio::test(start_paused = true)]
async fn a_question_with_no_deadline_waits_for_the_answer() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    tokio::spawn(fake_pentd(theirs, |q| vec![Message::Question(q)]));
    let session = Session::over_stream(ours);
    let day = Duration::from_secs(24 * 3600);
    let waited = tokio::time::timeout(day, session.ask(ask(None))).await;
    assert!(waited.is_err(), "the ask ended: {waited:?}");
}

#[tokio::test]
async fn a_deadline_names_the_number_of_its_question() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    tokio::spawn(fake_pentd(theirs, |q| vec![Message::Question(q)]));
    let session = Session::over_stream(ours);
    assert_eq!(
        session.ask(ask(Some(Duration::from_millis(300)))).await,
        Outcome::Deadline(Some(QuestionId(0)))
    );
}

#[tokio::test]
async fn a_verdict_answers_each_ask_of_the_same_question() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    // pentd answers the second ask, and both asks have the number 0,
    // as for the same access asked twice.
    tokio::spawn(fake_pentd(theirs, |q| {
        let same = Question {
            id: QuestionId(0),
            ask: q.ask.clone(),
        };
        if q.id.0 == 1 {
            vec![Message::Question(same), Message::Verdict(verdict(0))]
        } else {
            vec![Message::Question(same)]
        }
    }));
    let session = Session::over_stream(ours);
    let (a, b) = tokio::join!(session.ask(ask(None)), session.ask(ask(None)));
    assert_eq!(a, Outcome::Answered(verdict(0)));
    assert_eq!(b, Outcome::Answered(verdict(0)));
}

#[tokio::test]
async fn a_failure_of_pentd_refuses_at_once() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let session = Session::over_stream(ours);
    let start = tokio::time::Instant::now();
    // pentd numbers the question, then stops.
    let server = tokio::spawn(async move {
        let (read, mut write) = theirs.into_split();
        let mut lines = BufReader::new(read).lines();
        if let Ok(Some(line)) = lines.next_line().await {
            if let Ok(Message::Ask(ask)) = Message::decode_line(&line) {
                let q = Message::Question(Question {
                    id: QuestionId(3),
                    ask,
                });
                write
                    .write_all(q.encode_line().unwrap().as_bytes())
                    .await
                    .unwrap();
            }
        }
    });
    assert_eq!(session.ask(ask(None)).await, Outcome::Unavailable);
    assert!(start.elapsed() < Duration::from_secs(5));
    server.await.unwrap();
    // A later question gets the refusal too, at once.
    assert_eq!(session.ask(ask(None)).await, Outcome::Unavailable);
}

#[tokio::test]
async fn an_ask_that_cannot_be_one_line_fails_alone() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    tokio::spawn(fake_pentd(theirs, |q| {
        let id = q.id;
        vec![
            Message::Question(q),
            Message::Verdict(Verdict { id, ..verdict(0) }),
        ]
    }));
    let session = Session::over_stream(ours);
    let mut long = ask(None);
    long.program = "x".repeat(pent_rules::MAX_LINE_LEN);
    assert_eq!(session.ask(long).await, Outcome::Unavailable);
    // The connection is still good: the next question gets its verdict.
    assert_eq!(session.ask(ask(None)).await, Outcome::Answered(verdict(0)));
}

#[tokio::test]
async fn the_queue_of_events_has_a_limit() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    // pentd never reads, so the socket fills and the task waits on a
    // write.
    let session = Session::over_stream(ours);
    let event = Event {
        session: SessionId(0),
        time: Timestamp(0),
        program: "x".repeat(1000),
        request: Request::Localhost(std::num::NonZeroU16::new(1).unwrap()),
        decided_by: pent_rules::DecidedBy::Base(Decision::Deny),
        cause: None,
    };
    for _ in 0..3 * MAX_QUEUED_EVENTS {
        session.send_event(event.clone());
    }
    assert!(
        session.queued() <= MAX_QUEUED_EVENTS,
        "{}",
        session.queued()
    );
    assert!(session.queued() > 0, "the socket took each event");
    drop(theirs);
}

#[test]
fn the_replies_of_expired_questions_go() {
    let mut waiting = Waiting::default();
    for _ in 0..3 {
        let (reply, receiver) = mpsc::unbounded_channel();
        waiting.unnumbered.push_back(reply);
        drop(receiver);
    }
    for id in 0..3 {
        waiting.take(Message::Question(Question {
            id: QuestionId(id),
            ask: ask(None),
        }));
    }
    assert!(waiting.numbered.is_empty(), "the dead replies stay");
}

#[test]
fn a_refusal_with_a_number_does_not_take_the_place_of_a_number() {
    let mut waiting = Waiting::default();
    let (reply, mut receiver) = mpsc::unbounded_channel();
    waiting.unnumbered.push_back(reply);
    waiting.take(Message::Rejected(Rejected {
        id: Some(QuestionId(5)),
        reason: RejectReason::RuleNotKept,
    }));
    assert_eq!(waiting.unnumbered.len(), 1);
    assert!(receiver.try_recv().is_err());
}

#[tokio::test]
async fn a_rejected_ask_is_a_refusal() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    tokio::spawn(fake_pentd(theirs, |_| {
        vec![Message::Rejected(Rejected {
            id: None,
            reason: RejectReason::NotPermitted,
        })]
    }));
    let session = Session::over_stream(ours);
    assert_eq!(session.ask(ask(None)).await, Outcome::Unavailable);
}
