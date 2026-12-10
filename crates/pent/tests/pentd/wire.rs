//! A client of `pentd.sock` that sends and reads lines, and the asks that
//! the tests send.

use std::io::{BufRead as _, BufReader, Write as _};
use std::num::NonZeroU16;
use std::os::unix::net::UnixStream;

use pent_rules::{
    Ask, Class, Deadline, FileKind, Hold, Message, PathWidth, QuestionId, Request, RulePath,
    SessionId, Target, Timestamp, FILE_DEADLINE,
};

use crate::common;
use crate::common::e2e::TestResult;
use crate::support::{Runtime, WAIT};

/// A client of pentd that speaks lines.
pub(crate) struct Client {
    pub(crate) write: UnixStream,
    pub(crate) read: BufReader<UnixStream>,
}

impl Client {
    pub(crate) fn connect(rt: &Runtime) -> std::io::Result<Self> {
        let write = UnixStream::connect(rt.socket())?;
        write.set_read_timeout(Some(WAIT))?;
        let read = BufReader::new(write.try_clone()?);
        Ok(Self { write, read })
    }

    pub(crate) fn send(&mut self, message: Message) -> TestResult {
        self.write.write_all(message.encode_line()?.as_bytes())?;
        Ok(())
    }

    /// The next message, without the messages of the event stream of
    /// a watcher (`Session`, `Event`, `EventsDropped`): these tests
    /// check the questions and the verdicts, and the tests of the hub
    /// check the stream.
    pub(crate) fn recv(&mut self) -> Result<Message, common::e2e::BoxError> {
        loop {
            let message = self.recv_any()?;
            if !matches!(
                message,
                Message::Session(_) | Message::Event(_) | Message::EventsDropped(_)
            ) {
                return Ok(message);
            }
        }
    }

    /// The next message.
    fn recv_any(&mut self) -> Result<Message, common::e2e::BoxError> {
        let mut line = String::new();
        if self.read.read_line(&mut line)? == 0 {
            return Err("pentd closed the connection".into());
        }
        Ok(Message::decode_line(&line)?)
    }

    /// A session of `pent run` with the key `key`.
    pub(crate) fn session(rt: &Runtime, key: &str) -> Result<Self, common::e2e::BoxError> {
        Self::session_in(rt, key, None)
    }

    /// A session of `pent run` with the key `key` in the workspace
    /// `workspace`.
    pub(crate) fn session_in(
        rt: &Runtime,
        key: &str,
        workspace: Option<&str>,
    ) -> Result<Self, common::e2e::BoxError> {
        let mut client = Self::connect(rt)?;
        client.send(Message::Hold(Hold::Run {
            workspace: workspace.map(pent_rules::RulePath::new).transpose()?,
            key: key.parse()?,
            command: vec![key.to_string()],
            home: None,
        }))?;
        Ok(client)
    }

    /// Ask `ask` and return the number that pentd gives it.
    pub(crate) fn ask(&mut self, ask: Ask) -> Result<QuestionId, common::e2e::BoxError> {
        self.send(Message::Ask(ask))?;
        match self.recv()? {
            Message::Question(q) => Ok(q.id),
            other => Err(format!("pentd sent {other:?} in place of a number").into()),
        }
    }
}

pub(crate) fn port_ask(port: u16) -> Result<Ask, common::e2e::BoxError> {
    let port = NonZeroU16::new(port).ok_or("port 0")?;
    Ok(Ask {
        // pentd replaces these two values.
        session: SessionId(77),
        key: "ignored".parse()?,
        program: "psql".into(),
        context: pent_rules::Context::default(),
        request: Request::Localhost(port),
        class: Class::Normal,
        menu: vec![Target::Localhost(port)],
        asked: Timestamp(0),
        deadline: Deadline::new(FILE_DEADLINE)?,
    })
}

pub(crate) fn read_ask(path: &str, parent: &str) -> Result<Ask, common::e2e::BoxError> {
    let rp = RulePath::new(path)?;
    Ok(Ask {
        request: Request::File {
            kind: FileKind::Read,
            path: rp.clone(),
        },
        menu: vec![
            Target::File {
                kind: FileKind::Read,
                width: PathWidth::Exact(rp),
            },
            Target::File {
                kind: FileKind::Read,
                width: PathWidth::Subtree(RulePath::new(parent)?),
            },
        ],
        ..port_ask(1)?
    })
}
