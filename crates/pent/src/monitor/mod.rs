//! `pent monitor`: a terminal screen for the questions, the events and the
//! rules (`docs/design/pent.md`, section 11).
//!
//! - [`model`]: the state of the screen, without I/O.
//! - [`view`]: it draws the model.
//! - [`editor`]: the editor of the user for the file of a request.
//! - This module: the loop. It connects to pentd and sends `Watch`, it
//!   reads the keys in a thread, it reads the rule files for the rules
//!   tab, and it signs a project policy with the key of the user. It
//!   never starts pentd: without pentd, no question waits.

mod editor;
pub(crate) mod group;
pub(crate) mod model;
mod policies;
pub(crate) mod view;

use std::io::IsTerminal as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use pent_rules::Message;
use pent_settings::{RuleStore, RuntimeDir};
use ratatui::crossterm::event::{self, Event as TermEvent, KeyCode, KeyEventKind, KeyModifiers};
use tokio::io::{AsyncWriteExt as _, BufReader};
use tokio::sync::mpsc;

use crate::daemon::{call, read_message, DaemonError};
use crate::error::CliError;
use model::{Action, Key, KeyRules, Model};

/// An input of the terminal.
enum Input {
    /// A key.
    Key(Key),
    /// A new size: draw again.
    Resize,
}

/// `pent monitor`.
pub(crate) async fn monitor() -> Result<(), CliError> {
    if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() {
        return Err(CliError::Other("pent monitor needs a terminal".into()));
    }
    let runtime = RuntimeDir::from_env();
    let socket = runtime.pentd_socket();
    let stream = call::connect(&socket).await?;
    let (read, mut write) = stream.into_split();
    let io = |source| DaemonError::Io {
        path: socket.clone(),
        source,
    };
    let watch = Message::Watch.encode_line().map_err(DaemonError::from)?;
    write.write_all(watch.as_bytes()).await.map_err(io)?;

    // A task reads the lines, so a line never stops in the middle when the
    // other branch of the loop wins.
    let (lines_tx, mut lines) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut reader = BufReader::new(read);
        loop {
            let next = read_message(&mut reader).await;
            let end = !matches!(next, Ok(Some(_)));
            if lines_tx.send(next).is_err() || end {
                break;
            }
        }
    });
    let mut keys = Keys::spawn();
    let store = RuleStore::open_default().ok();

    let mut terminal = Screen::enter()?;
    let mut model = Model::default();
    model.set_home(dirs::home_dir());
    // A draw each second keeps the wait times of the requests true.
    let mut clock = tokio::time::interval(std::time::Duration::from_secs(1));
    loop {
        terminal
            .0
            .draw(|frame| view::draw(frame, &model))
            .map_err(CliError::Io)?;
        let actions = tokio::select! {
            line = lines.recv() => match line {
                Some(Ok(Some(message))) => model.apply(message),
                Some(Ok(None)) | None => return Err(DaemonError::Closed.into()),
                Some(Err(e)) => return Err(DaemonError::Read(e).into()),
            },
            _ = clock.tick() => Vec::new(),
            input = keys.rx.recv() => match input {
                Some(Input::Key(key)) => model.key(key),
                Some(Input::Resize) => Vec::new(),
                None => return Ok(()),
            },
        };
        for action in actions {
            match action {
                Action::Send(message) => {
                    let line = message.encode_line().map_err(DaemonError::from)?;
                    write.write_all(line.as_bytes()).await.map_err(io)?;
                }
                Action::LoadRules => {
                    let policies = policies::load(&model.workspaces(), model.home());
                    model.set_rules(load_rules(store.as_ref()), policies);
                }
                Action::Open(path) => {
                    // The editor takes the terminal: the key thread stops
                    // to read, and the screen goes back to normal. A key
                    // after `space` that the monitor did not use yet is
                    // dropped: it must not answer after the editor.
                    keys.pause().await;
                    keys.drop_waiting();
                    drop(terminal);
                    let opened = editor::open(&path).await;
                    terminal = Screen::enter()?;
                    keys.resume();
                    // The screen showed nothing while the editor ran
                    // (SEC-1).
                    model.editor_closed();
                    if let Err(text) = opened {
                        model.set_status(text);
                    }
                }
                Action::SignPolicy(question) => match sign_policy(&question) {
                    Ok(()) => {
                        let answer = Message::PolicyAnswer(pent_rules::PolicyAnswer {
                            id: question.id,
                            choice: pent_rules::PolicyChoice::Signed,
                        });
                        let line = answer.encode_line().map_err(DaemonError::from)?;
                        write.write_all(line.as_bytes()).await.map_err(io)?;
                    }
                    Err(text) => model.set_status(text),
                },
                Action::Quit => return Ok(()),
            }
        }
    }
}

/// Sign the text of the policy question `question` with the key of the
/// user (`pent policy sign`). The error is a text for the status line.
fn sign_policy(question: &pent_rules::PolicyQuestion) -> Result<(), String> {
    use pent_settings::sign::{sign_project, SignDirs, SignError};
    let dirs = pent_settings::PentDirs::from_env()
        .ok_or_else(|| "pent knows no home directory".to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let folder = question.ask.folder.as_path();
    match sign_project(&SignDirs::new(&dirs), folder, &question.ask.text, now) {
        Ok(_) => Ok(()),
        Err(SignError::NoKey { .. }) => {
            Err("you have no key: run `pent key init`, then press S again".to_string())
        }
        Err(e) => Err(pent_rules::safe(&format!("pent cannot sign: {e}")).into_owned()),
    }
}

/// The terminal in raw mode on the alternate screen. The drop gives the
/// terminal back, also after an error.
struct Screen(ratatui::DefaultTerminal);

impl Screen {
    /// Enter the screen. `ratatui::try_init` also gives the terminal back
    /// before a panic message.
    fn enter() -> Result<Self, CliError> {
        ratatui::try_init().map(Self).map_err(CliError::Io)
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        ratatui::restore();
    }
}

/// The keys of the terminal, read in a thread: the read of crossterm
/// blocks. The thread ends when the loop drops the receiver and the next
/// key comes, or when the process ends.
struct Keys {
    /// The keys and the new sizes.
    rx: mpsc::UnboundedReceiver<Input>,
    /// True while another program (the editor) has the terminal.
    paused: Arc<AtomicBool>,
    /// True when the thread saw `paused` and reads nothing.
    idle: Arc<AtomicBool>,
}

/// How long the key thread waits for a key before it checks `paused`.
const KEY_POLL: Duration = Duration::from_millis(50);

impl Keys {
    /// Start the thread.
    fn spawn() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let paused = Arc::new(AtomicBool::new(false));
        let idle = Arc::new(AtomicBool::new(false));
        let (their_paused, their_idle) = (Arc::clone(&paused), Arc::clone(&idle));
        std::thread::spawn(move || loop {
            if their_paused.load(Ordering::Acquire) {
                their_idle.store(true, Ordering::Release);
                std::thread::sleep(KEY_POLL);
                continue;
            }
            their_idle.store(false, Ordering::Release);
            match event::poll(KEY_POLL) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(_) => break,
            }
            // A pause between the poll and the read: the key is for the
            // editor.
            if their_paused.load(Ordering::Acquire) {
                continue;
            }
            let input = match event::read() {
                Ok(TermEvent::Key(key)) if key.kind != KeyEventKind::Release => {
                    if key.code == KeyCode::Char('c')
                        && key.modifiers.contains(KeyModifiers::CONTROL)
                    {
                        Some(Input::Key(Key::Esc))
                    } else {
                        map_key(key.code).map(Input::Key)
                    }
                }
                Ok(TermEvent::Resize(..)) => Some(Input::Resize),
                Ok(_) => None,
                Err(_) => break,
            };
            if let Some(input) = input {
                if tx.send(input).is_err() {
                    break;
                }
            }
        });
        Self { rx, paused, idle }
    }

    /// Stop the reads, and wait until the thread reads nothing, at most
    /// 1 s.
    async fn pause(&self) {
        // `idle` goes false first: a true from the last pause then cannot
        // end the wait before the thread saw this pause.
        self.idle.store(false, Ordering::Release);
        self.paused.store(true, Ordering::Release);
        let start = std::time::Instant::now();
        while !self.idle.load(Ordering::Acquire) && start.elapsed() < Duration::from_secs(1) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Drop the keys that wait: the keys in the channel, and the keys
    /// that crossterm read from the terminal but did not give yet. Call it
    /// after [`Keys::pause`].
    fn drop_waiting(&mut self) {
        while event::poll(Duration::ZERO).unwrap_or(false) {
            if event::read().is_err() {
                break;
            }
        }
        while self.rx.try_recv().is_ok() {}
    }

    /// Read the keys again.
    fn resume(&self) {
        self.paused.store(false, Ordering::Release);
        self.idle.store(false, Ordering::Release);
    }
}

/// The key of the model for a key of crossterm.
const fn map_key(code: KeyCode) -> Option<Key> {
    Some(match code {
        KeyCode::Up => Key::Up,
        KeyCode::Down => Key::Down,
        KeyCode::Left => Key::Left,
        KeyCode::Right => Key::Right,
        KeyCode::Tab => Key::Tab,
        KeyCode::BackTab => Key::BackTab,
        KeyCode::Enter => Key::Enter,
        KeyCode::Esc => Key::Esc,
        KeyCode::Char(c) => Key::Char(c),
        _ => return None,
    })
}

/// The rules of each key, as `pent rules show` reads them. A file that pent
/// cannot read gives its error, and the list goes on.
fn load_rules(store: Option<&RuleStore>) -> Vec<KeyRules> {
    let Some(store) = store else {
        return Vec::new();
    };
    let keys = match store.keys() {
        Ok(keys) => keys,
        Err(e) => {
            tracing::debug!("cannot list the rules: {e}");
            return Vec::new();
        }
    };
    keys.into_iter()
        .map(|key| {
            let rules = store
                .load(&key)
                .map(|set| set.rules)
                .map_err(|e| e.to_string());
            KeyRules { key, rules }
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests {
    use super::*;

    #[test]
    fn the_keys_of_crossterm_map_to_the_keys_of_the_model() {
        assert_eq!(map_key(KeyCode::Char('a')), Some(Key::Char('a')));
        assert_eq!(map_key(KeyCode::BackTab), Some(Key::BackTab));
        assert_eq!(map_key(KeyCode::F(1)), None);
    }

    #[test]
    fn the_rules_of_each_key_load_and_a_bad_file_keeps_its_error() {
        let state = tempfile::tempdir().unwrap();
        let dirs = pent_settings::PentDirs::from_vars(
            None,
            Some(state.path().into()),
            Some(state.path().into()),
        )
        .unwrap();
        let store = RuleStore::new(&dirs);
        std::fs::create_dir_all(dirs.rules_dir()).unwrap();
        std::fs::write(dirs.rules_dir().join("bad.toml"), "not toml [").unwrap();
        std::fs::write(dirs.rules_dir().join("good.toml"), "version = 2\n").unwrap();
        let rules = load_rules(Some(&store));
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].key.as_str(), "bad");
        assert!(rules[0].rules.is_err());
        assert_eq!(rules[1].rules, Ok(vec![]));
        assert!(load_rules(None).is_empty());
    }
}
