//! The seccomp filter of the recorder: the classic BPF program, and the
//! system calls that it traps or refuses.

use crate::SandboxError;

pub(super) const BPF_LD_W_ABS: u16 = 0x20;
pub(super) const BPF_JMP_JEQ_K: u16 = 0x15;
pub(super) const BPF_JMP_JGE_K: u16 = 0x35;
pub(super) const BPF_RET_K: u16 = 0x06;
pub(super) const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
pub(super) const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
// The cast is exact: ENOSYS is 38.
#[allow(clippy::cast_sign_loss)]
pub(super) const RET_ENOSYS: u32 = SECCOMP_RET_ERRNO | (libc::ENOSYS as u32);
pub(super) const RET_NOTIFY: u32 = libc::SECCOMP_RET_USER_NOTIF;
pub(super) const OFF_NR: u32 = 0;
pub(super) const OFF_ARCH: u32 = 4;
/// The offset of the first argument in `struct seccomp_data`: `nr` (4) +
/// `arch` (4) + `instruction_pointer` (8).
pub(super) const OFF_ARGS: u32 = 16;
/// The offsets of the low and of the high word of the argument `n`. A
/// classic BPF program reads four bytes at a time.
pub(super) const fn arg_words(n: u32) -> (u32, u32) {
    let base = OFF_ARGS + 8 * n;
    if cfg!(target_endian = "big") {
        (base + 4, base)
    } else {
        (base, base + 4)
    }
}
/// The x32 ABI on x86_64 sets this bit in the system call number.
// Only `NATIVE` of x86_64 uses the bit; another target has no x32 ABI.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(super) const X32_SYSCALL_BIT: u32 = 0x4000_0000;
pub(super) const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;

/// A system call that the supervisor needs only when it carries an
/// address. The address of `sendto(2)` is an argument, so the filter can
/// let a call without one through, with no cost for the child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AddrCall {
    /// The system call number.
    pub(crate) nr: u32,
    /// The index of the address argument.
    pub(crate) arg: u32,
}

/// The input of [`build_filter`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct FilterSpec<'a> {
    /// The `AUDIT_ARCH_*` value of the native ABI. A system call of another
    /// ABI gets `ENOSYS`, so that it cannot bypass the recorder.
    pub(crate) audit_arch: u32,
    /// A system call number at or above this value belongs to another ABI
    /// with the same `AUDIT_ARCH` (x32 on x86_64). It gets `ENOSYS`.
    pub(crate) foreign_nr_min: Option<u32>,
    /// The system calls that get `ENOSYS`.
    pub(crate) enosys: &'a [u32],
    /// The system calls that go to the supervisor.
    pub(crate) notify: &'a [u32],
    /// The system calls that go to the supervisor only when the argument
    /// `arg` is not a null pointer.
    pub(crate) addr_calls: &'a [AddrCall],
}

pub(super) const fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

pub(super) const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

/// Build the classic BPF program of the recorder.
///
/// The layout:
///
/// ```text
/// ld arch; jeq NATIVE else -> ENOSYS
/// ld nr
/// jge FOREIGN_MIN -> ENOSYS        (x86_64 only)
/// jeq E1 -> ENOSYS ...             (io_uring_setup)
/// jeq N1 -> NOTIFY ...             (the path system calls, connect, ...)
/// jeq sendto else -> next block    (one block for each address call)
/// ld args[n].lo; jeq 0 else -> NOTIFY
/// ld args[n].hi; jeq 0 -> ALLOW else -> NOTIFY
/// ret ALLOW
/// ret USER_NOTIF
/// ret ERRNO(ENOSYS)
/// ```
///
/// A block of an address call reads both words of the pointer: a program
/// can map a page whose address has the low word zero, and a half test
/// would let the call through.
///
/// # Errors
/// Returns `InvalidConfig` if a jump is longer than 255 instructions.
pub(crate) fn build_filter(spec: &FilterSpec<'_>) -> Result<Vec<libc::sock_filter>, SandboxError> {
    let checks = spec.enosys.len() + spec.notify.len() + usize::from(spec.foreign_nr_min.is_some());
    // The three returns, the two loads and the arch check, plus the five
    // instructions of each address call.
    let len = checks + 6 + spec.addr_calls.len() * 5;
    let ret_allow = len - 3;
    let ret_notify = len - 2;
    let ret_enosys = len - 1;
    let offset = |from: usize, to: usize| -> Result<u8, SandboxError> {
        to.checked_sub(from + 1)
            .and_then(|d| u8::try_from(d).ok())
            .ok_or_else(|| SandboxError::InvalidConfig("the seccomp filter is too long".into()))
    };
    let mut prog = Vec::with_capacity(len);
    prog.push(stmt(BPF_LD_W_ABS, OFF_ARCH));
    prog.push(jump(
        BPF_JMP_JEQ_K,
        spec.audit_arch,
        0,
        offset(1, ret_enosys)?,
    ));
    prog.push(stmt(BPF_LD_W_ABS, OFF_NR));
    if let Some(min) = spec.foreign_nr_min {
        let i = prog.len();
        prog.push(jump(BPF_JMP_JGE_K, min, offset(i, ret_enosys)?, 0));
    }
    for &nr in spec.enosys {
        let i = prog.len();
        prog.push(jump(BPF_JMP_JEQ_K, nr, offset(i, ret_enosys)?, 0));
    }
    for &nr in spec.notify {
        let i = prog.len();
        prog.push(jump(BPF_JMP_JEQ_K, nr, offset(i, ret_notify)?, 0));
    }
    for call in spec.addr_calls {
        // The block keeps the system call number in the accumulator for
        // the next block: the jump of another call leaves it alone.
        let (low, high) = arg_words(call.arg);
        let i = prog.len();
        prog.push(jump(BPF_JMP_JEQ_K, call.nr, 0, offset(i, i + 5)?));
        prog.push(stmt(BPF_LD_W_ABS, low));
        let i = prog.len();
        prog.push(jump(BPF_JMP_JEQ_K, 0, 0, offset(i, ret_notify)?));
        prog.push(stmt(BPF_LD_W_ABS, high));
        let i = prog.len();
        prog.push(jump(
            BPF_JMP_JEQ_K,
            0,
            offset(i, ret_allow)?,
            offset(i, ret_notify)?,
        ));
    }
    prog.push(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    prog.push(stmt(BPF_RET_K, RET_NOTIFY));
    prog.push(stmt(BPF_RET_K, RET_ENOSYS));
    Ok(prog)
}

// ── The trapped system calls ────────────────────────────────────────────────

/// The kind of a trapped system call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Call {
    Connect,
    /// A send that can carry a destination address.
    Send(SendCall),
}

/// The send system calls of the Unix socket control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SendCall {
    /// `sendto(2)`: the address and the payload are arguments.
    To,
    /// `sendmsg(2)`: a `struct msghdr` holds the address and the payload.
    Msg,
    /// `sendmmsg(2)`: an array of `struct mmsghdr`.
    Many,
}

/// The system calls of the Unix socket control and of the loopback control.
///
/// `sendto(2)` is not in this list. Its address is an argument, so the
/// filter tests it and traps only a call that carries one (see
/// [`SENDTO_CALL`]).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(super) const CONTROL_CALLS: &[(libc::c_long, Call)] = &[
    (libc::SYS_connect, Call::Connect),
    (libc::SYS_sendmsg, Call::Send(SendCall::Msg)),
    (libc::SYS_sendmmsg, Call::Send(SendCall::Many)),
];

/// No recorder exists for this CPU architecture.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(super) const CONTROL_CALLS: &[(libc::c_long, Call)] = &[];

/// `sendto(2)` and the index of its address argument.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(super) const SENDTO_CALL: Option<(libc::c_long, u32)> = Some((libc::SYS_sendto, 4));

/// No recorder exists for this CPU architecture.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(super) const SENDTO_CALL: Option<(libc::c_long, u32)> = None;

#[cfg(target_arch = "x86_64")]
pub(super) const NATIVE: Option<(u32, Option<u32>)> = Some((0xC000_003E, Some(X32_SYSCALL_BIT)));
#[cfg(target_arch = "aarch64")]
pub(super) const NATIVE: Option<(u32, Option<u32>)> = Some((0xC000_00B7, None));
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(super) const NATIVE: Option<(u32, Option<u32>)> = None;

/// Return the call kind of the native system call `nr`.
pub(super) fn decode(nr: i32) -> Option<Call> {
    let nr = libc::c_long::from(nr);
    if let Some((sendto, _)) = SENDTO_CALL {
        if sendto == nr {
            return Some(Call::Send(SendCall::To));
        }
    }
    CONTROL_CALLS
        .iter()
        .find(|(n, _)| *n == nr)
        .map(|(_, c)| *c)
}

/// Build the filter for the native ABI.
pub(super) fn native_filter() -> Result<Vec<libc::sock_filter>, SandboxError> {
    let Some((audit_arch, foreign_nr_min)) = NATIVE else {
        return Err(SandboxError::SandboxUnavailable {
            reason: "the seccomp recorder does not support this CPU architecture".into(),
            remediation: "Use x86_64 or aarch64".into(),
        });
    };
    let to_u32 = |n: libc::c_long| {
        u32::try_from(n).map_err(|_| SandboxError::InvalidConfig(format!("system call {n}")))
    };
    let notify = CONTROL_CALLS
        .iter()
        .map(|(n, _)| to_u32(*n))
        .collect::<Result<Vec<_>, _>>()?;
    // io_uring hides its operations from seccomp, and it has a connect
    // operation. The filter must remove it.
    let enosys = [to_u32(libc::SYS_io_uring_setup)?];
    let addr_calls: Vec<AddrCall> = SENDTO_CALL
        .map(|(nr, arg)| to_u32(nr).map(|nr| AddrCall { nr, arg }))
        .transpose()?
        .into_iter()
        .collect();
    build_filter(&FilterSpec {
        audit_arch,
        foreign_nr_min,
        enosys: &enosys,
        notify: &notify,
        addr_calls: &addr_calls,
    })
}
