//! The lock and the socket of pentd: the listener of socket activation,
//! the `flock` of one instance for each user, and the bind and the removal
//! of the socket.

use std::io::{Read as _, Seek as _, Write as _};
use std::os::fd::FromRawFd as _;
use std::path::Path;
use std::time::{Duration, Instant};

use tokio::net::UnixListener;

use super::Start;
use crate::daemon::DaemonError;

/// The first fd of socket activation (`SD_LISTEN_FDS_START`).
const LISTEN_FDS_START: i32 = 3;

/// How long a spawned or an activated pentd waits for the lock. A pentd
/// that stops gives the lock to the next one in this time.
const LOCK_WAIT: Duration = Duration::from_secs(5);

/// Take the listener of socket activation, when the variables of systemd
/// name this process.
///
/// # Errors
/// Returns `DaemonError::BadActivation` when the variables name this
/// process but fd 3 is not a Unix socket.
pub(crate) fn activated_listener() -> Result<Option<std::os::unix::net::UnixListener>, DaemonError>
{
    let ours = std::env::var("LISTEN_PID")
        .ok()
        .and_then(|p| p.parse::<u32>().ok())
        .is_some_and(|p| p == std::process::id());
    let one = std::env::var("LISTEN_FDS").ok().as_deref() == Some("1");
    if !ours || !one {
        return Ok(None);
    }
    // pentd keeps the variables. A change of the environment in a process
    // with more than one thread is not safe, and the runtime of tokio runs
    // already. A child of pentd sees `LISTEN_PID` with the PID of pentd, not
    // its own PID, so it ignores the variables, as systemd says.

    // SAFETY: `fstat` writes only into `stat`, a valid buffer of the right
    // size, and an invalid fd gives an error, not undefined behaviour.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: see above.
    let rc = unsafe { libc::fstat(LISTEN_FDS_START, &raw mut stat) };
    if rc != 0 || stat.st_mode & libc::S_IFMT != libc::S_IFSOCK {
        return Err(DaemonError::BadActivation);
    }
    // systemd passes fd 3 without `FD_CLOEXEC`. Without the flag, each child
    // of pentd (the notification hook) would get the listening socket of
    // pentd.sock and could accept the connections of `pent run`.
    // SAFETY: `fcntl` with `F_GETFD` and `F_SETFD` on a fd only reads and
    // sets the flags of the fd; it has no effect on memory.
    let flags = unsafe { libc::fcntl(LISTEN_FDS_START, libc::F_GETFD) };
    // SAFETY: see above.
    if flags < 0
        || unsafe { libc::fcntl(LISTEN_FDS_START, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0
    {
        return Err(DaemonError::BadActivation);
    }
    // SAFETY: systemd gave fd 3 to this process for this purpose, the check
    // above shows that it is a socket, and nothing else in pent owns it.
    let listener = unsafe { std::os::unix::net::UnixListener::from_raw_fd(LISTEN_FDS_START) };
    // A fd that is a socket but not an `AF_UNIX` listener fails here.
    if listener.local_addr().is_err() {
        return Err(DaemonError::BadActivation);
    }
    Ok(Some(listener))
}

/// The lock of pentd. The kernel ends it when the process ends.
pub(super) struct Lock {
    _file: std::fs::File,
}

/// Take the lock in `path`. `Foreground` tries one time. `Spawned` and
/// `Activated` wait up to [`LOCK_WAIT`], because another pentd can stop in
/// that time. Returns `None` for a `Spawned` pentd that did not get the
/// lock: the other pentd serves.
pub(super) async fn take_lock(path: &Path, start: &Start) -> Result<Option<Lock>, DaemonError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let io = |source| DaemonError::Io {
        path: path.to_path_buf(),
        source,
    };
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(io)?;
    let deadline = Instant::now() + LOCK_WAIT;
    let waits = matches!(start, Start::Spawned | Start::Activated(_));
    loop {
        match file.try_lock() {
            Ok(()) => break,
            Err(std::fs::TryLockError::WouldBlock) => {
                if waits && Instant::now() < deadline {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
                if matches!(start, Start::Spawned) {
                    return Ok(None);
                }
                return Err(DaemonError::Busy {
                    pid: holder_pid(&mut file).await,
                });
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(io(e)),
        }
    }
    file.set_len(0).map_err(io)?;
    file.rewind().map_err(io)?;
    file.write_all(std::process::id().to_string().as_bytes())
        .map_err(io)?;
    Ok(Some(Lock { _file: file }))
}

/// The PID in the lock file of the holder. The holder writes it just after
/// it takes the lock, so the file can still be empty: read it again for a
/// short time. The PID is only for the message; an unreadable file gives
/// `None`.
async fn holder_pid(file: &mut std::fs::File) -> Option<u32> {
    for _ in 0..20 {
        let mut text = String::new();
        if file.rewind().is_ok() && file.read_to_string(&mut text).is_ok() {
            if let Ok(pid) = text.trim().parse() {
                return Some(pid);
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    None
}

/// The identity of a socket file: its device and its inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FileId {
    dev: u64,
    ino: u64,
}

impl FileId {
    /// The identity of the file at `path`, without a link.
    fn of(path: &Path) -> std::io::Result<Self> {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::symlink_metadata(path)?;
        Ok(Self {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
}

/// Remove the socket at `path` only when it is still the socket `id`. Thus
/// pentd never removes a socket that another process put at the path, for
/// example the socket of systemd. A failure only leaves a stale socket, and
/// the next pentd removes it.
pub(super) fn remove_own_socket(path: &Path, id: FileId) {
    match FileId::of(path) {
        Ok(now) if now == id => {
            if let Err(e) = std::fs::remove_file(path) {
                tracing::debug!("cannot remove {}: {e}", path.display());
            }
        }
        Ok(_) => tracing::debug!("{} is another socket now; pentd keeps it", path.display()),
        Err(e) => tracing::debug!("cannot read {}: {e}", path.display()),
    }
}

/// Bind the socket at `path` with the mode `0600`.
///
/// The caller holds the lock, so no other pentd serves a socket at the path.
/// But systemd can listen there before its pentd starts, and systemd does
/// not hold the lock. Thus pentd removes a socket only when a connection to
/// it fails: then nobody listens, and the socket is stale.
pub(super) fn bind(path: &Path) -> Result<(UnixListener, FileId), DaemonError> {
    use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
    let io = |source| DaemonError::Io {
        path: path.to_path_buf(),
        source,
    };
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err(DaemonError::Listening {
                    path: path.to_path_buf(),
                });
            }
            std::fs::remove_file(path).map_err(io)?;
        }
        Ok(_) => {
            return Err(DaemonError::NotASocket {
                path: path.to_path_buf(),
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io(e)),
    }
    let listener = UnixListener::bind(path).map_err(io)?;
    // The directory has the mode 0700, so no other user can reach the
    // socket between the bind and the chmod.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(io)?;
    let id = FileId::of(path).map_err(io)?;
    Ok((listener, id))
}
