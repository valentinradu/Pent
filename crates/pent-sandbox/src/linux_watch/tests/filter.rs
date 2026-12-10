//! The tests of the seccomp filter, with a small BPF interpreter.

use super::*;

// ── BPF ────────────────────────────────────────────────────────────────

/// A small classic BPF interpreter for the instructions that
/// `build_filter` uses. Returns `None` for an invalid program.
fn run_bpf(prog: &[libc::sock_filter], nr: u32, arch: u32) -> Option<u32> {
    run_bpf_with_args(prog, nr, arch, &[])
}

/// The same interpreter, with the arguments of the system call.
fn run_bpf_with_args(prog: &[libc::sock_filter], nr: u32, arch: u32, args: &[u64]) -> Option<u32> {
    let mut data = [0u8; 64];
    data.get_mut(0..4)?.copy_from_slice(&nr.to_ne_bytes());
    data.get_mut(4..8)?.copy_from_slice(&arch.to_ne_bytes());
    for (i, arg) in args.iter().enumerate() {
        let at = 16 + i * 8;
        data.get_mut(at..at + 8)?
            .copy_from_slice(&arg.to_ne_bytes());
    }
    let mut acc = 0u32;
    let mut pc = 0usize;
    for _ in 0..prog.len() {
        let ins = prog.get(pc)?;
        let k = ins.k as usize;
        match ins.code {
            BPF_LD_W_ABS => {
                acc = u32::from_ne_bytes(data.get(k..k + 4)?.try_into().ok()?);
                pc += 1;
            }
            BPF_JMP_JEQ_K => {
                pc += 1 + usize::from(if acc == ins.k { ins.jt } else { ins.jf });
            }
            BPF_JMP_JGE_K => {
                pc += 1 + usize::from(if acc >= ins.k { ins.jt } else { ins.jf });
            }
            BPF_RET_K => return Some(ins.k),
            _ => return None,
        }
    }
    None
}

#[test]
fn filter_routes_each_class() -> TestResult {
    let spec = FilterSpec {
        audit_arch: 0xC000_003E,
        foreign_nr_min: Some(X32_SYSCALL_BIT),
        enosys: &[425],
        notify: &[2, 257, 42],
        addr_calls: &[],
    };
    let prog = build_filter(&spec)?;
    let arch = spec.audit_arch;
    assert_eq!(run_bpf(&prog, 257, arch), Some(RET_NOTIFY));
    assert_eq!(run_bpf(&prog, 2, arch), Some(RET_NOTIFY));
    assert_eq!(run_bpf(&prog, 42, arch), Some(RET_NOTIFY));
    assert_eq!(run_bpf(&prog, 39, arch), Some(SECCOMP_RET_ALLOW));
    assert_eq!(run_bpf(&prog, 425, arch), Some(RET_ENOSYS));
    // x32: openat with the x32 bit must not bypass the recorder.
    assert_eq!(
        run_bpf(&prog, X32_SYSCALL_BIT | 257, arch),
        Some(RET_ENOSYS)
    );
    // i386 compat calls get ENOSYS.
    assert_eq!(run_bpf(&prog, 5, 0x4000_0003), Some(RET_ENOSYS));
    Ok(())
}

#[test]
fn filter_without_foreign_range() -> TestResult {
    let spec = FilterSpec {
        audit_arch: 0xC000_00B7,
        foreign_nr_min: None,
        enosys: &[425],
        notify: &[56],
        addr_calls: &[],
    };
    let prog = build_filter(&spec)?;
    assert_eq!(run_bpf(&prog, 56, 0xC000_00B7), Some(RET_NOTIFY));
    assert_eq!(
        run_bpf(&prog, 0x4000_0038, 0xC000_00B7),
        Some(SECCOMP_RET_ALLOW)
    );
    assert_eq!(run_bpf(&prog, 56, 0x4000_0028), Some(RET_ENOSYS));
    Ok(())
}

#[test]
fn filter_rejects_a_too_long_jump() {
    let notify: Vec<u32> = (0..300).collect();
    let spec = FilterSpec {
        audit_arch: 1,
        foreign_nr_min: None,
        enosys: &[],
        notify: &notify,
        addr_calls: &[],
    };
    assert!(build_filter(&spec).is_err());
}

#[test]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn native_filter_covers_the_calls() -> TestResult {
    let prog = native_filter()?;
    let Some((arch, _)) = NATIVE else {
        return Err("no native spec".into());
    };
    for (nr, _) in CONTROL_CALLS {
        assert_eq!(run_bpf(&prog, u32::try_from(*nr)?, arch), Some(RET_NOTIFY));
    }
    let uring = u32::try_from(libc::SYS_io_uring_setup)?;
    assert_eq!(run_bpf(&prog, uring, arch), Some(RET_ENOSYS));
    let getpid = u32::try_from(libc::SYS_getpid)?;
    assert_eq!(run_bpf(&prog, getpid, arch), Some(SECCOMP_RET_ALLOW));
    assert_eq!(
        decode(i32::try_from(libc::SYS_connect)?),
        Some(Call::Connect)
    );
    assert_eq!(decode(i32::try_from(libc::SYS_getpid)?), None);
    Ok(())
}
#[test]
fn ioctl_numbers_match_the_kernel_headers() {
    assert_eq!(NOTIF_RECV, 0xC050_2100);
    assert_eq!(NOTIF_SEND, 0xC018_2101);
    assert_eq!(NOTIF_ID_VALID, 0x4008_2102);
    assert_eq!(NOTIF_ADDFD, 0x4018_2103);
    assert_eq!(NOTIF_SET_FLAGS, 0x4008_2104);
    assert_eq!(std::mem::size_of::<NotifAddfd>(), 24);
}

/// A call with an address goes to the supervisor; the same call
/// without one runs with no notification. The filter reads both words
/// of the pointer: a program can map a page whose address has the low
/// word zero.
#[test]
fn filter_traps_a_send_that_carries_an_address() -> TestResult {
    let spec = FilterSpec {
        audit_arch: 0xC000_003E,
        foreign_nr_min: Some(X32_SYSCALL_BIT),
        enosys: &[425],
        notify: &[42],
        addr_calls: &[AddrCall { nr: 44, arg: 4 }, AddrCall { nr: 307, arg: 1 }],
    };
    let prog = build_filter(&spec)?;
    let arch = spec.audit_arch;
    let with_addr = [0, 0, 0, 0, 0x7fff_0000_1234, 110];
    let no_addr = [0, 0, 0, 0, 0, 0];
    // Only the low word is zero: the pointer is not null.
    let high_only = [0u64, 0, 0, 0, 0x1_0000_0000, 110];
    assert_eq!(
        run_bpf_with_args(&prog, 44, arch, &with_addr),
        Some(RET_NOTIFY)
    );
    assert_eq!(
        run_bpf_with_args(&prog, 44, arch, &no_addr),
        Some(SECCOMP_RET_ALLOW)
    );
    assert_eq!(
        run_bpf_with_args(&prog, 44, arch, &high_only),
        Some(RET_NOTIFY)
    );
    // The second block reads its own argument.
    assert_eq!(
        run_bpf_with_args(&prog, 307, arch, &[0, 0x4242, 0, 0, 0, 0]),
        Some(RET_NOTIFY)
    );
    assert_eq!(
        run_bpf_with_args(&prog, 307, arch, &no_addr),
        Some(SECCOMP_RET_ALLOW)
    );
    // The other classes keep their answer.
    assert_eq!(
        run_bpf_with_args(&prog, 42, arch, &no_addr),
        Some(RET_NOTIFY)
    );
    assert_eq!(run_bpf(&prog, 425, arch), Some(RET_ENOSYS));
    assert_eq!(run_bpf(&prog, 39, arch), Some(SECCOMP_RET_ALLOW));
    assert_eq!(run_bpf(&prog, 5, 0x4000_0003), Some(RET_ENOSYS));
    Ok(())
}

/// The filter leaves `socket(2)` and `socketpair(2)` alone: the child
/// makes a Unix socket of its own, and the control of the address
/// decides what it reaches.
#[test]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn filter_permits_the_unix_family() -> TestResult {
    let Some((arch, _)) = NATIVE else {
        return Err("no native spec".into());
    };
    // The cast is exact: AF_UNIX is 1.
    #[allow(clippy::cast_sign_loss)]
    let unix = libc::AF_UNIX as u64;
    let prog = native_filter()?;
    for call in [libc::SYS_socket, libc::SYS_socketpair] {
        let nr = u32::try_from(call)?;
        assert_eq!(
            run_bpf_with_args(&prog, nr, arch, &[unix, 0, 0, 0, 0, 0]),
            Some(SECCOMP_RET_ALLOW),
            "the call {call} must run"
        );
    }
    Ok(())
}

/// The filter traps the calls of the Unix socket control and nothing
/// else, and it keeps `io_uring_setup` away: io_uring has a connect
/// operation that seccomp does not see.
#[test]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn connect_only_filter_traps_the_control_calls() -> TestResult {
    let prog = native_filter()?;
    let Some((arch, _)) = NATIVE else {
        return Err("no native spec".into());
    };
    for call in [libc::SYS_connect, libc::SYS_sendmsg, libc::SYS_sendmmsg] {
        assert_eq!(
            run_bpf(&prog, u32::try_from(call)?, arch),
            Some(RET_NOTIFY),
            "the call {call} must go to the supervisor"
        );
    }
    // `sendto` goes to the supervisor only with an address.
    let sendto = u32::try_from(libc::SYS_sendto)?;
    assert_eq!(
        run_bpf_with_args(&prog, sendto, arch, &[3, 0, 0, 0, 0x7fff_0000, 110]),
        Some(RET_NOTIFY)
    );
    assert_eq!(
        run_bpf_with_args(&prog, sendto, arch, &[3, 0, 0, 0, 0, 0]),
        Some(SECCOMP_RET_ALLOW)
    );
    let openat = u32::try_from(libc::SYS_openat)?;
    assert_eq!(run_bpf(&prog, openat, arch), Some(SECCOMP_RET_ALLOW));
    let uring = u32::try_from(libc::SYS_io_uring_setup)?;
    assert_eq!(run_bpf(&prog, uring, arch), Some(RET_ENOSYS));
    Ok(())
}
