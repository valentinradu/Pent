//! The connection of a session to pentd: connect and hold, and start pentd
//! when no pentd answers.

use std::path::Path;
use std::time::Duration;

use pent_settings::RuntimeDir;
use tokio::io::AsyncWriteExt as _;
use tokio::net::UnixStream;

use crate::daemon::DaemonError;

/// How long the client waits for a pentd that it started.
const START_WAIT: Duration = Duration::from_secs(3);

/// The pause between two tries to connect.
const RETRY_PAUSE: Duration = Duration::from_millis(25);

/// Connect and send the hold. When no pentd answers, start one and try
/// again until [`START_WAIT`]. When the started pentd stops before a
/// connection works, the client stops at once: pentd cannot start (for
/// example, a file is at the path of the socket), and the run must not wait
/// for nothing.
pub(super) async fn connect_or_start(
    runtime: &RuntimeDir,
    socket: &Path,
    line: &str,
) -> Result<UnixStream, DaemonError> {
    if let Ok(stream) = connect_and_send(socket, line).await {
        return Ok(stream);
    }
    runtime.ensure()?;
    let started = start_pentd(socket)?;
    let deadline = tokio::time::Instant::now() + START_WAIT;
    loop {
        // Read the end of pentd before the connect, so a pentd that served
        // and then stopped still gets its last try.
        let ended = started.try_recv().is_ok();
        match connect_and_send(socket, line).await {
            Ok(stream) => return Ok(stream),
            Err(source) if ended || tokio::time::Instant::now() >= deadline => {
                return Err(DaemonError::Unreachable {
                    path: socket.to_path_buf(),
                    source,
                })
            }
            Err(_) => tokio::time::sleep(RETRY_PAUSE).await,
        }
    }
}

/// Connect to `socket` and send `line`.
async fn connect_and_send(socket: &Path, line: &str) -> std::io::Result<UnixStream> {
    let mut stream = UnixStream::connect(socket).await?;
    stream.write_all(line.as_bytes()).await?;
    Ok(stream)
}

/// Start `pent daemon --spawned` in its own process group, with no
/// terminal, so a Ctrl-C in the terminal of `pent run` does not stop it.
/// The receiver gets a message when that pentd ends.
fn start_pentd(socket: &Path) -> Result<std::sync::mpsc::Receiver<()>, DaemonError> {
    use std::os::unix::process::CommandExt as _;
    let io = |source| DaemonError::Io {
        path: socket.to_path_buf(),
        source,
    };
    let exe = std::env::current_exe().map_err(io)?;
    let mut child = std::process::Command::new(exe)
        .args(["daemon", "--spawned"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(io)?;
    // Reap the child when it ends, so it does not stay as a zombie while
    // `pent run` runs. pentd normally ends after `pent run`.
    let (ended, ended_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        if let Err(e) = child.wait() {
            tracing::debug!("cannot wait for pentd: {e}");
        }
        // The client can be gone already; then nobody needs the message.
        let _ = ended.send(());
    });
    Ok(ended_rx)
}
