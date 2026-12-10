//! The seccomp supervisor of `pent run`.
//!
//! # The filter
//!
//! The child installs a seccomp filter as the last step before `exec`. The
//! filter returns `SECCOMP_RET_USER_NOTIF` for the calls of the Unix socket
//! control and of the loopback control (see `CONTROL_CALLS` and
//! `SENDTO_CALL`). It returns `ENOSYS` for `io_uring_setup`, because
//! io_uring has a connect operation and a send operation that seccomp does
//! not see. A program that uses io_uring falls back to normal system calls.
//!
//! The filter returns `ENOSYS` for each system call of another ABI (i386
//! and x32 on x86_64, arm32 on aarch64), so that such a call cannot bypass
//! the supervisor. Thus a 32-bit program does not run under `pent run`.
//!
//! The filter lets a `sendto(2)` with a null address pointer through
//! without a notification, because the address is an argument. A
//! `sendmsg(2)` carries its address in memory, so each one costs a
//! notification.
//!
//! # The hand-over of the listener
//!
//! The child must not hand the seccomp listener over with `SCM_RIGHTS`:
//! the filter traps `sendmsg(2)`, and the supervisor cannot answer a
//! notification before it holds the listener. The child sends a pidfd of
//! itself first, and the supervisor takes the listener with
//! `pidfd_getfd(2)`; see [`RecorderChild::install_in_child`]. If the child
//! dies before it sends, the supervisor reads EOF.
//!
//! # The control of the Unix sockets
//!
//! For `connect(2)`, `sendto(2)`, `sendmsg(2)` and `sendmmsg(2)` the
//! supervisor does not answer `CONTINUE` for an `AF_UNIX` path. It makes
//! each permitted call itself, or it refuses the call. This pattern has no
//! race, because the kernel never reads the address again. See
//! [`crate::linux_unixconn`], which states the answer of each of the four
//! calls. The cost is one notification for each such call of the child.
//!
//! # The loopback of the host
//!
//! The same trap of `connect(2)` serves a TCP socket with a loopback
//! address: the supervisor connects to a port of the host that the policy
//! opens, and gives the socket to the child. See [`crate::linux_loopback`].
//!
//! # The events
//!
//! The supervisor sends an event for each decision of the decider (a rule,
//! a flag or an answer) on the event channel of the run.
//!
//! # The supervisor
//!
//! On Linux 6.6 and later, the supervisor asks for synchronous wake-ups
//! (`SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP`). This decreases the cost of one
//! notification.
//!
//! The supervisor fails open for a call that it does not control. It never
//! stops while a process uses the filter: if the listener closes, each
//! trapped system call of the program fails with `ENOSYS`.
//!
//! The kernel reports `POLLHUP` on the listener when no task uses the filter
//! any more. A task stops to use the filter when its parent reaps it. Then
//! the supervisor ends and the event channel closes. Thus the caller must
//! wait for the direct child before it waits for the end of the channel.

mod connect;
mod filter;
mod host_loopback;
mod notif;
mod parse;
mod read;
mod send;
mod setup;
mod supervisor;
mod workers;

pub(crate) use setup::{start_recorder, RecorderChild, RecorderPlan, RecorderSetup};

#[cfg(test)]
mod tests;
