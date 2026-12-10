//! The supervisor loop: it receives each notification, sends it to the
//! control of its call, and sends the answer.

use std::collections::HashMap;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::mpsc;

use pent_rules::{ProcessInfo, WatchEvent};

use super::filter::{decode, Call};
use super::notif::{
    aligned_buffer, fail_resp, give_resp, notif_id_valid, send_resp, Answer, NOTIF_FD_SYNC_WAKE_UP,
    NOTIF_RECV, NOTIF_SET_FLAGS, SECCOMP_GET_NOTIF_SIZES,
};
use super::parse::parse_tgid;
use super::setup::RecorderPlan;
use super::workers::WorkerSlots;

/// A cache of the process of each thread: the TGID and the `comm` of the
/// process.
#[derive(Default)]
pub(super) struct ProcCache {
    map: HashMap<u32, ProcessInfo>,
}

impl ProcCache {
    const MAX: usize = 4096;

    pub(super) fn get(&mut self, tid: u32) -> ProcessInfo {
        if let Some(info) = self.map.get(&tid) {
            return info.clone();
        }
        if self.map.len() >= Self::MAX {
            self.map.clear();
        }
        let pid = std::fs::read_to_string(format!("/proc/{tid}/status"))
            .ok()
            .and_then(|s| parse_tgid(&s))
            .unwrap_or(tid);
        let name = std::fs::read(format!("/proc/{pid}/comm"))
            .map(|b| String::from_utf8_lossy(b.strip_suffix(b"\n").unwrap_or(&b)).into_owned())
            .unwrap_or_default();
        let info = ProcessInfo { pid, name };
        self.map.insert(tid, info.clone());
        info
    }
}

pub(super) struct Supervisor {
    pub(super) listener: OwnedFd,
    /// The control of `connect(2)` to a Unix socket.
    pub(super) unix: crate::linux_unixconn::UnixControl,
    /// The control of a TCP connection to the loopback of the host.
    pub(super) loopback: crate::linux_loopback::LoopbackControl,
    /// The answer to the current notification.
    pub(super) answer: Answer,
    pub(super) procs: ProcCache,
    pub(super) page: usize,
    /// The buffer for `SECCOMP_IOCTL_NOTIF_RECV` (the kernel size or more).
    pub(super) req: Vec<u64>,
    /// The buffer for `SECCOMP_IOCTL_NOTIF_SEND`.
    pub(super) resp: Vec<u64>,
    /// The buffer for the payload of a send that the supervisor performs.
    pub(super) send_buf: Vec<u8>,
    /// The events of the current notification.
    pub(super) out: Vec<WatchEvent>,
    /// The number of unexpected errors (the log shows only the first few).
    pub(super) errors: u32,
    /// The event channel, for the worker threads. `run` sets it.
    pub(super) events: Option<mpsc::Sender<WatchEvent>>,
    /// The busy worker threads of each pool.
    pub(super) workers: WorkerSlots,
    /// The decider of a Unix socket or a port that the lists do not hold.
    /// A worker thread asks it.
    pub(super) decider: Option<std::sync::Arc<dyn crate::AccessDecider>>,
    /// The listening sockets of the host, for a question about a port.
    pub(super) host_tables: crate::linux_loopback::HostTables,
}

impl Supervisor {
    pub(super) fn new(listener: OwnedFd, plan: RecorderPlan) -> Self {
        let mut sizes = libc::seccomp_notif_sizes {
            seccomp_notif: 0,
            seccomp_notif_resp: 0,
            seccomp_data: 0,
        };
        // SAFETY: the kernel writes a `struct seccomp_notif_sizes` into
        // `sizes`.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_GET_NOTIF_SIZES,
                0u32,
                std::ptr::addr_of_mut!(sizes),
            )
        };
        let (req_len, resp_len) = if ret == 0 {
            (
                usize::from(sizes.seccomp_notif),
                usize::from(sizes.seccomp_notif_resp),
            )
        } else {
            (0, 0)
        };
        // SAFETY: sysconf has no preconditions.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page = usize::try_from(page)
            .ok()
            .filter(|&p| p >= 4096)
            .unwrap_or(4096);
        Self {
            listener,
            unix: plan.unix,
            loopback: plan.loopback,
            answer: Answer::Continue,
            procs: ProcCache::default(),
            page,
            req: aligned_buffer(req_len.max(std::mem::size_of::<libc::seccomp_notif>())),
            resp: aligned_buffer(resp_len.max(std::mem::size_of::<libc::seccomp_notif_resp>())),
            send_buf: Vec::new(),
            out: Vec::new(),
            errors: 0,
            events: None,
            workers: WorkerSlots::default(),
            decider: plan.decider,
            host_tables: crate::linux_loopback::HostTables::default(),
        }
    }

    fn log_error(&mut self, what: &str, err: &std::io::Error) {
        self.errors = self.errors.saturating_add(1);
        if self.errors <= 5 {
            tracing::warn!("seccomp recorder: {what}: {err}");
        }
    }

    /// Serve notifications until no task uses the filter.
    pub(super) fn run(mut self, tx: &mpsc::Sender<WatchEvent>) {
        self.events = Some(tx.clone());
        // SAFETY: the ioctl takes an integer argument. An older kernel
        // returns EINVAL; the recorder then works with normal wake-ups.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe {
            libc::ioctl(
                self.listener.as_raw_fd(),
                NOTIF_SET_FLAGS,
                NOTIF_FD_SYNC_WAKE_UP,
            )
        };
        if ret != 0 {
            tracing::debug!(
                "seccomp recorder: no synchronous wake-up: {}",
                std::io::Error::last_os_error()
            );
        }
        loop {
            let mut pfd = libc::pollfd {
                fd: self.listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` is one valid pollfd.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let ret = unsafe { libc::poll(&raw mut pfd, 1, -1) };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted {
                    // Do not stop: a closed listener breaks the program.
                    self.log_error("poll", &err);
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                continue;
            }
            if pfd.revents & libc::POLLIN != 0 {
                self.serve_one();
                for event in self.out.drain(..) {
                    // The caller can drop the receiver; the recorder still
                    // answers each notification, so the error is ignored.
                    let _ = tx.send(event);
                }
                continue;
            }
            if pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                return;
            }
        }
    }

    /// Receive one notification, record it and answer `CONTINUE`.
    fn serve_one(&mut self) {
        self.req.fill(0);
        // SAFETY: `req` is a zeroed, aligned buffer at least as large as the
        // kernel `struct seccomp_notif`.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret =
            unsafe { libc::ioctl(self.listener.as_raw_fd(), NOTIF_RECV, self.req.as_mut_ptr()) };
        if ret != 0 {
            let err = std::io::Error::last_os_error();
            // ENOENT: the task died or a signal interrupted the call.
            if !matches!(err.raw_os_error(), Some(libc::ENOENT | libc::EINTR)) {
                self.log_error("NOTIF_RECV", &err);
            }
            return;
        }
        // SAFETY: the buffer is aligned for u64 and holds an initialized
        // `struct seccomp_notif` (plain integers) at its start.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let notif = unsafe { std::ptr::read(self.req.as_ptr().cast::<libc::seccomp_notif>()) };
        self.out.clear();
        self.answer = Answer::Continue;
        self.record(&notif);
        if !self.out.is_empty() && !self.id_valid(notif.id) {
            // The task died; its PID can belong to another process now.
            self.out.clear();
        }
        self.respond(notif.id);
    }

    pub(super) fn id_valid(&self, id: u64) -> bool {
        notif_id_valid(&self.listener, id)
    }

    fn respond(&mut self, id: u64) {
        let answer = std::mem::replace(&mut self.answer, Answer::Continue);
        let resp = match answer {
            // A worker thread answers this notification.
            Answer::Deferred => return,
            Answer::Continue => libc::seccomp_notif_resp {
                id,
                val: 0,
                error: 0,
                // The flag value is 1.
                #[allow(clippy::cast_possible_truncation)]
                flags: libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32,
            },
            Answer::Fail(err) => fail_resp(id, err),
            Answer::Return(val) => libc::seccomp_notif_resp {
                id,
                val,
                error: 0,
                flags: 0,
            },
            Answer::Give {
                fd,
                at,
                cloexec,
                error,
            } => give_resp(&self.listener, id, &fd, at, cloexec, error),
        };
        if let Err(err) = send_resp(&self.listener, &mut self.resp, resp) {
            self.log_error("NOTIF_SEND", &err);
        }
    }

    /// Turn one notification into events in `self.out`.
    fn record(&mut self, notif: &libc::seccomp_notif) {
        let Some(call) = decode(notif.data.nr) else {
            return;
        };
        match call {
            Call::Connect => self.record_connect(notif),
            Call::Send(kind) => self.record_send(notif, kind),
        }
    }

    /// Fail the current call with `err`, but only with enforcement. Watch
    /// mode records and changes nothing.
    pub(super) fn fail_if_enforced(&mut self, err: i32) {
        if self.unix.enforces() {
            self.answer = Answer::Fail(err);
        }
    }
}
