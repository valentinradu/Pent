//! The server of pentd.
//!
//! - **One instance for each user.** pentd takes `flock` on
//!   `<runtime>/pentd.lock` before it touches the socket. Thus only the
//!   holder of the lock removes a stale socket or binds a new one.
//! - **The socket** `<runtime>/pentd.sock` has the mode `0600` in a
//!   directory with the mode `0700`. pentd also checks the user ID of each
//!   peer with `SO_PEERCRED`, and it closes the connection of another user.
//! - **A hold is a live connection** that sent [`Message::Hold`](pent_rules::Message::Hold). pentd
//!   stops [`linger`](super::linger) after the last hold ends. A crash of a
//!   holder closes its connection, so a crash cannot leave a count behind.
//!   pentd also stops after the linger time when no hold comes at all, for
//!   example when the `pent run` that started it stops at once.

mod socket;

use std::os::fd::AsRawFd as _;
use std::sync::Arc;
use std::time::Duration;

use pent_settings::RuntimeDir;
use tokio::io::BufReader;
use tokio::net::{UnixListener, UnixStream};

use super::hub::{ConnectionGuard, Hub, Outbox, Role};
use super::{read_message, DaemonError};

pub(crate) use socket::activated_listener;
use socket::{bind, remove_own_socket, take_lock};

/// The pause after a failed `accept(2)`, for example at the limit of file
/// descriptors, so the loop does not spin.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// How a pentd starts.
#[derive(Debug)]
pub(crate) enum Start {
    /// `pent daemon` by hand. It holds itself and stops on a signal. A
    /// second one gives `DaemonError::Busy`.
    Foreground,
    /// `pent daemon --spawned`, from `pent run`. It does not hold itself. It
    /// waits for the lock, and when another pentd keeps it, it stops in
    /// silence: that pentd serves.
    Spawned,
    /// The systemd user unit, with the socket from `LISTEN_FDS`. It holds
    /// itself, and it never removes the socket: systemd owns it.
    Activated(std::os::unix::net::UnixListener),
}

/// Run pentd until a signal, or until [`linger`](super::linger) after the
/// last hold.
///
/// # Errors
/// Returns the errors of the runtime directory, of the lock and of the
/// socket.
pub(crate) async fn serve(
    runtime: &RuntimeDir,
    start: Start,
    linger: Duration,
) -> Result<(), DaemonError> {
    runtime.ensure()?;
    let Some(_lock) = take_lock(&runtime.pentd_lock(), &start).await? else {
        tracing::debug!("another pentd serves; this one stops");
        return Ok(());
    };
    let socket = runtime.pentd_socket();
    let (listener, holds_itself, own_socket) = match start {
        Start::Foreground => {
            let (listener, id) = bind(&socket)?;
            (listener, true, Some(id))
        }
        Start::Spawned => match bind(&socket) {
            Ok((listener, id)) => (listener, false, Some(id)),
            // systemd listens: its pentd serves, so this one stops.
            Err(DaemonError::Listening { .. }) => {
                tracing::debug!("another process listens on the socket; this pentd stops");
                return Ok(());
            }
            Err(e) => return Err(e),
        },
        Start::Activated(listener) => {
            listener
                .set_nonblocking(true)
                .map_err(|source| DaemonError::Io {
                    path: socket.clone(),
                    source,
                })?;
            let listener = UnixListener::from_std(listener).map_err(|source| DaemonError::Io {
                path: socket.clone(),
                source,
            })?;
            (listener, true, None)
        }
    };
    tracing::info!("pentd listens on {}", socket.display());

    let result = accept_loop(&listener, holds_itself, linger).await;
    // Remove the socket before the lock ends, so the next pentd never sees
    // a socket that nobody serves. The socket of systemd stays.
    if let Some(id) = own_socket {
        remove_own_socket(&socket, id);
    }
    result
}

/// How long the writer of an ended connection may send what is left.
const WRITER_DRAIN: Duration = Duration::from_secs(5);

/// How often pentd drops the old questions of ended sessions.
const EXPIRE_EVERY: Duration = Duration::from_secs(30);

/// Accept connections until a signal, or until the linger time after the
/// last hold and the last open question.
async fn accept_loop(
    listener: &UnixListener,
    holds_itself: bool,
    linger: Duration,
) -> Result<(), DaemonError> {
    use tokio::signal::unix::{signal, SignalKind};
    let signal_err = |source| DaemonError::Io {
        path: "signal handler".into(),
        source,
    };
    let mut term = signal(SignalKind::terminate()).map_err(signal_err)?;
    let mut int = signal(SignalKind::interrupt()).map_err(signal_err)?;

    let rules = match pent_settings::RuleStore::open_default() {
        Ok(store) => Some(store),
        Err(e) => {
            tracing::warn!("pentd cannot find the rule files: {e}");
            None
        }
    };
    // One read of the advisor settings for the classes and the advisor, so the
    // pent class holds the port of the server that the hub asks.
    let advisor = match crate::advisor::settings() {
        Ok(advisor) => Some(advisor),
        Err(e) => {
            tracing::error!(
                "pentd cannot read the advisor settings: {e}; it runs without an advisor"
            );
            None
        }
    };
    let profiles = match pent_settings::RuleStore::open_profiles() {
        Ok(store) => Some(store),
        Err(e) => {
            tracing::warn!("pentd cannot find the profiles: {e}");
            None
        }
    };
    let hub = Hub::new(
        rules,
        profiles,
        classifier(&advisor.clone().unwrap_or_default()),
    );
    // At the start of each run, the classes again from the settings; a
    // settings file that pentd cannot read keeps the classes as they are.
    hub.set_class_source(Box::new(|| {
        crate::advisor::settings()
            .ok()
            .and_then(|advisor| classifier(&advisor))
    }));
    // The advisor before the first connection: a run that asks at once must
    // find it. pentd does not wait for the server here.
    if let Some(advisor) = &advisor {
        crate::advisor::configure(&hub, advisor);
    }
    // The hook watches the new questions from here, before the first
    // connection: a subscription inside the task could come after the
    // first question, and that question would start no hook.
    let new_questions = hub.watch_new_questions();
    let _notifier = NotifyTask(tokio::spawn(super::notify::run(
        Arc::clone(&hub),
        new_questions,
    )));
    let mut changes = hub.subscribe();
    let own_uid = pent_settings::current_uid();
    let mut idle_since = (!holds_itself).then(tokio::time::Instant::now);
    let mut last_opened = 0_u64;
    let mut expire = tokio::time::interval(EXPIRE_EVERY);
    let mut flush = tokio::time::interval(super::hub::FLUSH_EVERY);
    flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let stop_at = idle_since.map(|t| t + linger);
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    // The count starts here, before the task, so the linger
                    // cannot stop pentd before the first message.
                    let live = hub.connection();
                    tokio::spawn(connection(stream, Arc::clone(&hub), own_uid, live));
                }
                Err(e) => {
                    tracing::warn!("pentd cannot accept a connection: {e}");
                    tokio::time::sleep(ACCEPT_PAUSE).await;
                }
            },
            Ok(()) = changes.changed() => {
                let activity = *changes.borrow_and_update();
                idle_since = next_idle(
                    idle_since,
                    activity,
                    &mut last_opened,
                    holds_itself,
                    tokio::time::Instant::now(),
                );
            }
            _ = expire.tick() => hub.expire(),
            _ = flush.tick() => hub.flush_events(),
            () = sleep_until(stop_at) => {
                tracing::info!(
                    "pentd stops: no hold and no open question for {} ms",
                    linger.as_millis()
                );
                return Ok(());
            }
            _ = term.recv() => return Ok(()),
            _ = int.recv() => return Ok(()),
        }
    }
}

/// The classes of the user: the home directory, the directories of pent
/// (config, state, runtime) also when the XDG variables move them, and the
/// port and the key file of the advisor of `advisor`. Returns
/// `None` when the home directory is not known.
fn classifier(advisor: &pent_settings::AdvisorSettings) -> Option<super::classes::Classes> {
    let Some(home) = dirs::home_dir() else {
        tracing::warn!("pentd does not know the home directory; it refuses each question");
        return None;
    };
    Some(super::classes::Classes::of_user(&home, advisor))
}

/// The directories of pent that the XDG variables can move: the runtime
/// directory, and the config and state directories.
pub(crate) fn pent_dirs() -> Vec<std::path::PathBuf> {
    pent_settings::PentDirs::all_from_env()
}

/// The start of the idle time after a change of `activity`, or `None` when
/// something keeps pentd alive. A connection that came since the last look
/// (`opened` changed) starts the idle time again, also when the channel
/// merged its open and its close into one change.
fn next_idle(
    since: Option<tokio::time::Instant>,
    activity: super::hub::Activity,
    last_opened: &mut u64,
    holds_itself: bool,
    now: tokio::time::Instant,
) -> Option<tokio::time::Instant> {
    let fresh = activity.opened != *last_opened;
    *last_opened = activity.opened;
    if holds_itself || !activity.is_idle() {
        return None;
    }
    match since {
        Some(since) if !fresh => Some(since),
        _ => Some(now),
    }
}

/// The task of the notification hook. It stops when pentd stops.
struct NotifyTask(tokio::task::JoinHandle<()>);

impl Drop for NotifyTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Sleep until `at`, or forever for `None`.
async fn sleep_until(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Serve one connection: a reader, and a writer task for the messages of
/// pentd.
async fn connection(stream: UnixStream, hub: Arc<Hub>, own_uid: u32, live: ConnectionGuard) {
    if !super::is_same_user(&stream, own_uid) {
        tracing::warn!("pentd refuses a peer of another user, or one with no credentials");
        return;
    }
    let fd = stream.as_raw_fd();
    let (read, mut write) = stream.into_split();
    let (outbox, mut inbox, close) = Outbox::new();
    let mut writer = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt as _;
        // The hub encodes each message; the writer only writes.
        while let Some(batch) = inbox.recv().await {
            if write.write_all(batch.as_bytes()).await.is_err() {
                break;
            }
        }
    });

    let mut reader = BufReader::new(read);
    let mut role = Role::Client;
    let full = loop {
        tokio::select! {
            read = read_message(&mut reader) => match read {
                Ok(Some(message)) => hub.handle(&mut role, &outbox, message).await,
                Ok(None) => break false,
                Err(e) => {
                    tracing::debug!("fd {fd}: pentd closes the connection: {e}");
                    break false;
                }
            },
            () = close.notified() => {
                tracing::debug!("fd {fd}: the client does not read; pentd closes the connection");
                break true;
            }
        }
    };
    hub.end(role, &outbox);
    drop(outbox);
    if full {
        // The writer waits on a client that does not read.
        writer.abort();
    } else if tokio::time::timeout(WRITER_DRAIN, &mut writer)
        .await
        .is_err()
    {
        // The writer sends what is left; a client that stops reading now
        // does not keep the task alive.
        writer.abort();
    }
    drop(live);
}

#[cfg(test)]
mod tests;
