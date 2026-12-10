//! The end of the orphans of the command when the sandbox has no PID
//! namespace: the stub kills and reaps each child in its children list.

use super::raw::{write_all_fd, write_stderr_static};
use super::supervisor::SUPERVISED_PID;
use std::sync::atomic::Ordering;

/// What the sandbox does with an orphan of the command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Orphans {
    /// The sandbox ends each orphan when the command exits: PID 1 of the
    /// PID namespace does it, or the stub without a PID namespace (see
    /// [`fork_stub`](super::stub::fork_stub)).
    End,
    /// A run without enforcement keeps them, as a plain shell does.
    Keep,
}

/// The time that [`end_orphans`] waits for the orphans after the first
/// `SIGKILL`. A process in an uninterruptible sleep does not die before
/// its sleep ends, and the run must not wait for it without end.
const ORPHAN_DEADLINE: libc::timespec = libc::timespec {
    tv_sec: 5,
    tv_nsec: 0,
};

/// The pause between two reads of the children list in [`end_orphans`].
const ORPHAN_POLL: libc::timespec = libc::timespec {
    tv_sec: 0,
    tv_nsec: 10_000_000,
};

/// The PIDs of a children list: decimal numbers, each followed by a space.
///
/// A read can stop in the middle of a number, so a number without a space
/// after it is not a PID: a part of "12345" is "123", the PID of another
/// process. Only a PID above 0 comes out, because `kill(0)` and `kill(-1)`
/// reach processes outside the tree. No allocation.
pub(super) fn child_pids(list: &[u8]) -> impl Iterator<Item = libc::pid_t> + '_ {
    let complete = match list.iter().rposition(|b| *b == b' ') {
        Some(end) => list.get(..end).unwrap_or_default(),
        None => &[],
    };
    complete
        .split(|b| *b == b' ')
        .filter_map(|digits| {
            if digits.is_empty() {
                return None;
            }
            digits.iter().try_fold(0, |pid: libc::pid_t, b| {
                let digit = libc::pid_t::from(b.checked_sub(b'0').filter(|d| *d <= 9)?);
                pid.checked_mul(10)?.checked_add(digit)
            })
        })
        .filter(|pid| *pid > 0)
}

/// The steps of [`end_tree`]. The stub does them with system calls
/// ([`StubTree`]); a test drives a model of a tree.
pub(super) trait OrphanTree {
    /// Read the children list into `buf` and return the number of bytes.
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize>;
    /// Send `SIGKILL` to the child `pid`.
    fn kill(&mut self, pid: libc::pid_t);
    /// Reap the child `pid` when it has ended. Returns true when it is
    /// reaped. Never blocks.
    fn reap(&mut self, pid: libc::pid_t) -> bool;
    /// Whether the deadline has passed.
    fn expired(&mut self) -> bool;
    /// Wait a short time before the next read.
    fn pause(&mut self);
}

/// The result of [`end_tree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OrphanEnd {
    /// The children list is empty.
    Done,
    /// The children list cannot be read.
    ReadFailed,
    /// The deadline passed. The value is the number of children in the
    /// last list.
    Left(usize),
}

/// End each child in the children list of `tree`. Async-signal-safe: no
/// allocation, one buffer on the stack.
///
/// Each loop reads the list, sends `SIGKILL` to each child in it, and
/// reaps each child that has ended. A child of a killed process then comes
/// up to the stub, and a later loop gets it. The loop ends when the list is
/// empty, or when the deadline passes: a child in an uninterruptible sleep
/// does not die, and a tree can fork as fast as the stub kills.
///
/// Each `kill` and each `reap` names a PID of the list that this loop
/// read, and the kills come before the reaps. Thus no PID that the loop
/// reaped gets a signal later.
pub(super) fn end_tree(tree: &mut impl OrphanTree) -> OrphanEnd {
    let mut buf = [0u8; 4096];
    loop {
        let n = match tree.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return OrphanEnd::ReadFailed,
        };
        let list = buf.get(..n).unwrap_or_default();
        let count = child_pids(list).count();
        if count == 0 {
            return OrphanEnd::Done;
        }
        if tree.expired() {
            return OrphanEnd::Left(count);
        }
        for pid in child_pids(list) {
            tree.kill(pid);
        }
        let mut reaped = 0usize;
        for pid in child_pids(list) {
            if tree.reap(pid) {
                reaped = reaped.saturating_add(1);
            }
        }
        if reaped < count {
            tree.pause();
        }
    }
}

/// The children of the stub, with real system calls. Async-signal-safe.
struct StubTree {
    /// The children list; see `become_subreaper`.
    fd: libc::c_int,
    /// The end of the wait, on `CLOCK_MONOTONIC`.
    deadline: libc::timespec,
}

impl StubTree {
    /// The tree of the list `fd`, with the deadline [`ORPHAN_DEADLINE`]
    /// from now.
    fn new(fd: libc::c_int) -> Self {
        let now = monotonic_now();
        Self {
            fd,
            deadline: libc::timespec {
                tv_sec: now.tv_sec.saturating_add(ORPHAN_DEADLINE.tv_sec),
                tv_nsec: now.tv_nsec,
            },
        }
    }
}

/// The time of `CLOCK_MONOTONIC`. Async-signal-safe.
fn monotonic_now() -> libc::timespec {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime(2) writes into a valid `timespec`. It cannot
    // fail for `CLOCK_MONOTONIC` and a valid pointer.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut now) };
    now
}

impl OrphanTree for StubTree {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // SAFETY: `buf` is a valid, writable buffer of `buf.len()` bytes.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let n = unsafe { libc::pread(self.fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(n.unsigned_abs())
    }

    fn kill(&mut self, pid: libc::pid_t) {
        // SAFETY: kill(2) with integer arguments only; `pid` is a child of
        // this process (see `end_orphans`).
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }

    fn reap(&mut self, pid: libc::pid_t) -> bool {
        // SAFETY: waitpid(2) on a child of this process, with no status.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let done = unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
        // A negative value with `ECHILD` also says that the child is gone.
        done == pid
            || (done < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD))
    }

    fn expired(&mut self) -> bool {
        let now = monotonic_now();
        (now.tv_sec, now.tv_nsec) >= (self.deadline.tv_sec, self.deadline.tv_nsec)
    }

    fn pause(&mut self) {
        let pause = ORPHAN_POLL;
        // SAFETY: nanosleep(2) reads a valid `timespec`; an early end by a
        // signal only makes the pause shorter.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::nanosleep(&raw const pause, std::ptr::null_mut()) };
    }
}

/// Write `n` in decimal digits at the end of `buf`, and return the digits.
/// No allocation.
pub(super) fn decimal(mut n: usize, buf: &mut [u8; 20]) -> &[u8] {
    let mut start = buf.len();
    while let Some(next) = start.checked_sub(1) {
        start = next;
        if let Some(slot) = buf.get_mut(start) {
            // `n % 10` is below 10, so the cast keeps the value.
            #[allow(clippy::cast_possible_truncation)]
            {
                *slot = b'0'.saturating_add((n % 10) as u8);
            }
        }
        n /= 10;
        if n == 0 {
            break;
        }
    }
    buf.get(start..).unwrap_or_default()
}

/// Write the line that names the children that did not end in time.
/// Async-signal-safe.
fn write_orphans_left(count: usize) {
    const HEAD: &[u8] = b"pent: ";
    const TAIL: &[u8] =
        b" processes of the sandbox did not stop after SIGKILL in 5 s: they can outlive the command\n";
    let mut digits = [0u8; 20];
    let digits = decimal(count, &mut digits);
    let mut line = [0u8; 160];
    let mut len = 0usize;
    for part in [HEAD, digits, TAIL] {
        let end = len.saturating_add(part.len());
        if let Some(slot) = line.get_mut(len..end) {
            slot.copy_from_slice(part);
            len = end;
        }
    }
    // Nothing can answer a failed write to stderr.
    let _ = write_all_fd(2, line.get(..len).unwrap_or_default());
}

/// End each process that the stub still has as a child, after the end of
/// the command. Async-signal-safe.
///
/// Each orphan of the tree is a child of the stub (the stub is a
/// subreaper), or a child of a subreaper in the tree. [`end_tree`] kills
/// and reaps them until the list is empty or [`ORPHAN_DEADLINE`] passes.
/// After the deadline the stub writes one line and ends like the command.
///
/// Why each PID is a process of the tree: a child stays a child of the
/// stub until the stub reaps it, also as a zombie, and the kernel does not
/// give its PID to another process before that. Only the stub reaps its
/// children (`SIGCHLD` has the default action, see
/// [`fork_stub`](super::stub::fork_stub)), and it reaps a listed child only
/// after the kill. During the run it reaps only
/// a child that has ended, and it sends no signal then (see
/// `reap_finished_except`). Thus each `kill` reaches a child of the stub.
pub(super) fn end_orphans(children: Option<libc::c_int>) {
    // The command is gone. A forwarded signal must not reach its old PID.
    SUPERVISED_PID.store(0, Ordering::Relaxed);
    let Some(fd) = children else {
        return;
    };
    match end_tree(&mut StubTree::new(fd)) {
        OrphanEnd::Done => {}
        OrphanEnd::ReadFailed => write_stderr_static(
            b"pent: the sandbox cannot read its children: a background process can outlive the command\n",
        ),
        OrphanEnd::Left(count) => write_orphans_left(count),
    }
}
