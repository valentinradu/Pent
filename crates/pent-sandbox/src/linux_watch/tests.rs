
use super::*;
use crate::SandboxConfig;

/// The questions and the connections have their own slots: a full
/// pool of questions leaves each slot of the connections free, and a
/// slot goes back when its worker ends.
#[test]
fn the_questions_never_take_the_slots_of_the_connections() {
    let slots = WorkerSlots::default();
    let questions: Vec<Slot> = (0..MAX_QUESTION_WORKERS)
        .filter_map(|_| slots.take(Pool::Question))
        .collect();
    assert_eq!(questions.len(), MAX_QUESTION_WORKERS);
    assert!(slots.take(Pool::Question).is_none(), "the pool has a limit");
    let connects: Vec<Slot> = (0..MAX_CONNECT_WORKERS)
        .filter_map(|_| slots.take(Pool::Connect))
        .collect();
    assert_eq!(connects.len(), MAX_CONNECT_WORKERS);
    assert!(slots.take(Pool::Connect).is_none());
    drop(questions);
    assert!(slots.take(Pool::Question).is_some(), "a slot goes back");
}
use serial_test::serial;
use std::time::Duration;

type TestResult = Result<(), Box<dyn std::error::Error>>;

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

/// The offsets of `struct msghdr` and the parse of its fields.
#[test]
fn msghdr_fields_come_from_the_bytes() {
    assert_eq!(MSGHDR_LEN, 56, "the layout of a 64-bit kernel");
    assert_eq!(MMSGHDR_LEN, 64);
    assert_eq!(IOVEC_LEN, 16);
    let mut bytes = [0u8; MSGHDR_LEN];
    let put = |b: &mut [u8; MSGHDR_LEN], at: usize, v: u64| {
        if let Some(slot) = b.get_mut(at..at + 8) {
            slot.copy_from_slice(&v.to_ne_bytes());
        }
    };
    put(
        &mut bytes,
        std::mem::offset_of!(libc::msghdr, msg_name),
        0x11,
    );
    put(
        &mut bytes,
        std::mem::offset_of!(libc::msghdr, msg_namelen),
        110,
    );
    put(
        &mut bytes,
        std::mem::offset_of!(libc::msghdr, msg_iov),
        0x22,
    );
    put(
        &mut bytes,
        std::mem::offset_of!(libc::msghdr, msg_iovlen),
        2,
    );
    put(
        &mut bytes,
        std::mem::offset_of!(libc::msghdr, msg_controllen),
        16,
    );
    assert_eq!(
        parse_msghdr(&bytes),
        Some(MsgHdr {
            name: 0x11,
            namelen: 110,
            iov: 0x22,
            iovlen: 2,
            controllen: 16,
        })
    );
    // `msg_namelen` is 32 bits wide: the next field does not leak in.
    assert_eq!(parse_msghdr(&[0u8; 8]), None);
}

/// The payload ranges come from the `iovec` array of the message.
#[test]
fn iovecs_give_the_payload_ranges() {
    let mut bytes = [0u8; 2 * IOVEC_LEN];
    let put = |b: &mut [u8], at: usize, v: u64| {
        if let Some(slot) = b.get_mut(at..at + 8) {
            slot.copy_from_slice(&v.to_ne_bytes());
        }
    };
    put(&mut bytes, 0, 0x1000);
    put(&mut bytes, 8, 4);
    put(&mut bytes, IOVEC_LEN, 0x2000);
    put(&mut bytes, IOVEC_LEN + 8, 7);
    assert_eq!(parse_iovecs(&bytes, 2), vec![(0x1000, 4), (0x2000, 7)]);
    // A count above the bytes stops at the end of the array.
    assert_eq!(parse_iovecs(&bytes, 4), vec![(0x1000, 4), (0x2000, 7)]);
    assert!(parse_iovecs(&[], 2).is_empty());
}

// ── Flags and paths ────────────────────────────────────────────────────

#[test]
fn resolve_uses_the_base_only_for_relative_paths() {
    let base = || Some(PathBuf::from("/work/dir"));
    assert_eq!(
        resolve_path(b"/etc/passwd", base),
        Some(PathBuf::from("/etc/passwd"))
    );
    assert_eq!(
        resolve_path(b"x/../y", base),
        Some(PathBuf::from("/work/dir/y"))
    );
    assert_eq!(resolve_path(b"../z", base), Some(PathBuf::from("/work/z")));
    assert_eq!(resolve_path(b"x", || Some(PathBuf::from("pipe:[7]"))), None);
    assert_eq!(resolve_path(b"x", || None), None);
}

#[test]
fn tgid_is_parsed_from_status() {
    let status =
        "Name:\tnode\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t4242\nNgid:\t0\nPid:\t4250\n";
    assert_eq!(parse_tgid(status), Some(4242));
    assert_eq!(parse_tgid("Name:\tx\n"), None);
}

#[test]
fn remote_ranges_split_at_the_page_end() {
    let (r, n) = remote_ranges(0x1000, 4096, 4096);
    assert_eq!((n, r[0]), (1, (0x1000, 4096)));
    let (r, n) = remote_ranges(0x1ff0, 4096, 4096);
    assert_eq!(n, 2);
    assert_eq!(r[0], (0x1ff0, 16));
    assert_eq!(r[1], (0x2000, 4080));
    let (r, n) = remote_ranges(0x1ff0, 8, 4096);
    assert_eq!((n, r[0]), (1, (0x1ff0, 8)));
}

#[test]
fn unix_targets() {
    let resolve = |raw: &[u8]| resolve_path(raw, || Some(PathBuf::from("/cwd")));
    let target = |bytes: &[u8]| unix_target(bytes, resolve);
    let path = |p: &str| Some(UnixAddr::Path(PathBuf::from(p)));
    let name = |n: &str| Some(UnixAddr::Abstract(n.to_string()));
    assert_eq!(target(b"/run/x.sock\0\0"), path("/run/x.sock"));
    assert_eq!(target(b"rel.sock"), path("/cwd/rel.sock"));
    assert_eq!(target(b"\0abstract"), name("abstract"));
    // The kernel keeps the whole address of an abstract name, so the
    // trailing zero bytes of the buffer do not belong to it.
    assert_eq!(target(b"\0abs\0\0"), name("abs"));
    assert_eq!(target(b""), None);
    assert_eq!(target(b"/run/x.sock"), path("/run/x.sock"));
}

// ── End-to-end ─────────────────────────────────────────────────────────

/// Return true if this host permits a user namespace, a mount namespace
/// and a seccomp listener for an unprivileged process.
fn recorder_available() -> bool {
    let prog = [stmt(BPF_RET_K, SECCOMP_RET_ALLOW)];
    // SAFETY: the child uses only raw system calls and `_exit`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return false;
    }
    if pid == 0 {
        // SAFETY: raw system calls in the forked child, then `_exit`.
        unsafe {
            if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) != 0 {
                libc::_exit(1);
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                libc::_exit(2);
            }
            let fprog = libc::sock_fprog {
                len: 1,
                filter: prog.as_ptr().cast_mut(),
            };
            let fd = libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
                std::ptr::addr_of!(fprog),
            );
            libc::_exit(if fd < 0 { 3 } else { 0 });
        }
    }
    let mut status = 0;
    // SAFETY: wait for the child that this function forked.
    let ret = unsafe { libc::waitpid(pid, &mut status, 0) };
    ret == pid && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
}

struct Setup {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
    config: SandboxConfig,
}

fn setup() -> Result<Option<Setup>, Box<dyn std::error::Error>> {
    if !recorder_available() {
        eprintln!("skip: user namespaces or seccomp listeners are not available");
        return Ok(None);
    }
    let mut env = crate::build_env(&[]);
    let tmp = tempfile::tempdir()?;
    let dir = std::fs::canonicalize(tmp.path())?;
    env.insert("T".to_string(), dir.to_string_lossy().into_owned());
    let config = SandboxConfig::new(dir.clone(), crate::system_default_paths(), dir.clone())
        .with_env(env)
        .with_network(crate::NetworkMode::Unrestricted);
    Ok(Some(Setup {
        _tmp: tmp,
        dir,
        config,
    }))
}

// ── The control of the Unix socket connections ─────────────────────────

/// A sandbox that runs `python3` with the allowlist `sockets`. The
/// probe writes its result to `<dir>/out`, because the child keeps the
/// standard streams of the test process.
fn python_sandbox(s: &Setup, sockets: Vec<PathBuf>) -> Option<(SandboxConfig, PathBuf)> {
    if crate::check_availability().is_err() {
        eprintln!("skip: Landlock is not available");
        return None;
    }
    let path_env = s.config.env.get("PATH").cloned().unwrap_or_default();
    let Some(py) = crate::find_in_path("python3", &path_env) else {
        eprintln!("skip: no python3 in PATH");
        return None;
    };
    let mut config = s.config.clone();
    config.unix_sockets = sockets;
    Some((config, py))
}

/// Run `script` with `python3` under the sandbox and return the text
/// that the script wrote to `<dir>/out`.
fn run_probe(
    s: &Setup,
    config: &SandboxConfig,
    py: &Path,
    script: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let out = s.dir.join("out");
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_file(&out);
    let file = s.dir.join("probe.py");
    std::fs::write(&file, script)?;
    let args = vec![
        "-I".to_string(),
        file.to_string_lossy().into_owned(),
        out.to_string_lossy().into_owned(),
    ];
    let mut child = crate::spawn_sandboxed(config, &py.to_string_lossy(), &args)?;
    child.child.wait()?;
    Ok(std::fs::read_to_string(&out).unwrap_or_default())
}

/// The body of one probe: connect, and write the result to the file.
fn probe_script(kind: &str, target: &str) -> String {
    format!(
        "import socket, sys\n\
             out = open(sys.argv[1], 'w')\n\
             try:\n\
             \x20   s = socket.socket(socket.AF_UNIX, socket.{kind})\n\
             \x20   s.settimeout(5)\n\
             \x20   s.connect({target})\n\
             \x20   s.sendall(b'PING')\n\
             \x20   out.write('OK ' + repr(s.recv(32)))\n\
             except OSError as e:\n\
             \x20   out.write('ERR %d' % (e.errno or 0))\n\
             out.close()\n"
    )
}

/// The child reaches a socket that the allowlist names: the supervisor
/// makes the connection and gives the connected socket to the child.
#[test]
#[serial]
fn unix_connect_to_a_socket_on_the_list_works() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let sock = s.dir.join("allowed.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock)?;
    let server = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4];
            // A fake peer: the other side can be gone, and the test checks
            // what arrives, not this result.
            let _ = std::io::Read::read_exact(&mut stream, &mut buf);
            let _ = std::io::Write::write_all(&mut stream, b"PONG");
        }
    });
    let Some((config, py)) = python_sandbox(&s, vec![sock.clone()]) else {
        return Ok(());
    };
    let script = probe_script("SOCK_STREAM", &format!("{:?}", sock.to_string_lossy()));
    let text = run_probe(&s, &config, &py, &script)?;
    server.join().map_err(|_| "the server thread failed")?;
    assert!(text.contains("PONG"), "{text}");
    Ok(())
}

/// A socket that the allowlist does not name gets EACCES.
#[test]
#[serial]
fn unix_connect_outside_the_list_gets_eacces() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let allowed = s.dir.join("allowed.sock");
    let denied = s.dir.join("denied.sock");
    let _keep = std::os::unix::net::UnixListener::bind(&allowed)?;
    let victim = std::os::unix::net::UnixListener::bind(&denied)?;
    let server = std::thread::spawn(move || {
        // The child must not reach this socket. The accept ends with
        // the connection of the test below.
        if let Ok((mut stream, _)) = victim.accept() {
            // A fake peer: the other side can be gone, and the test checks
            // what arrives, not this result.
            let _ = std::io::Write::write_all(&mut stream, b"SECRET");
        }
    });
    let Some((config, py)) = python_sandbox(&s, vec![allowed]) else {
        return Ok(());
    };
    let script = probe_script("SOCK_STREAM", &format!("{:?}", denied.to_string_lossy()));
    let text = run_probe(&s, &config, &py, &script)?;
    assert_eq!(text, format!("ERR {}", libc::EACCES), "{text}");
    drop(std::os::unix::net::UnixStream::connect(&denied));
    server.join().map_err(|_| "the server thread failed")?;
    Ok(())
}

/// An abstract address is refused when the child has no network
/// namespace of its own: the names of the host are then in reach. The
/// `setup` configuration has `--network unrestricted`.
#[test]
#[serial]
fn unix_connect_to_an_abstract_name_is_refused() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let allowed = s.dir.join("allowed.sock");
    let _keep = std::os::unix::net::UnixListener::bind(&allowed)?;
    let Some((config, py)) = python_sandbox(&s, vec![allowed]) else {
        return Ok(());
    };
    let script = probe_script("SOCK_STREAM", "'\\0pent-test-abstract'");
    let text = run_probe(&s, &config, &py, &script)?;
    assert_eq!(text, format!("ERR {}", libc::EACCES), "{text}");
    Ok(())
}

/// A datagram socket on the list works too: the supervisor reads the
/// kind of the socket of the child and makes a socket of that kind.
#[test]
#[serial]
fn unix_connect_works_for_a_datagram_socket() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let sock = s.dir.join("dgram.sock");
    let server = std::os::unix::net::UnixDatagram::bind(&sock)?;
    server.set_read_timeout(Some(Duration::from_secs(10)))?;
    let Some((config, py)) = python_sandbox(&s, vec![sock.clone()]) else {
        return Ok(());
    };
    let script = probe_script("SOCK_DGRAM", &format!("{:?}", sock.to_string_lossy()));
    let text = run_probe(&s, &config, &py, &script)?;
    let mut buf = [0u8; 8];
    let n = server.recv(&mut buf)?;
    assert_eq!(buf.get(..n), Some(b"PING".as_slice()), "{text}");
    Ok(())
}

/// A connection to a TCP address keeps its way: the supervisor answers
/// `CONTINUE` for an address family that is not `AF_UNIX`.
#[test]
#[serial]
fn a_tcp_connect_is_not_affected() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let server = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            // A fake peer: the other side can be gone, and the test checks
            // what arrives, not this result.
            let _ = std::io::Write::write_all(&mut stream, b"TCPOK");
        }
    });
    let Some((config, py)) = python_sandbox(&s, Vec::new()) else {
        return Ok(());
    };
    let script = format!(
        "import socket, sys\n\
             out = open(sys.argv[1], 'w')\n\
             try:\n\
             \x20   s = socket.create_connection(('127.0.0.1', {port}), 5)\n\
             \x20   out.write('OK ' + repr(s.recv(32)))\n\
             except OSError as e:\n\
             \x20   out.write('ERR %d' % (e.errno or 0))\n\
             out.close()\n"
    );
    let text = run_probe(&s, &config, &py, &script)?;
    server.join().map_err(|_| "the server thread failed")?;
    assert!(text.contains("TCPOK"), "{text}");
    Ok(())
}

/// With an empty allowlist the child still makes a Unix socket: the
/// control of the address decides what it reaches, and every path gets
/// `EACCES`. `socketpair` keeps working too.
#[test]
#[serial]
fn an_empty_list_permits_the_family_and_refuses_each_path() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let sock = s.dir.join("victim.sock");
    let _keep = std::os::unix::net::UnixListener::bind(&sock)?;
    let Some((config, py)) = python_sandbox(&s, Vec::new()) else {
        return Ok(());
    };
    let script = probe_script("SOCK_STREAM", &format!("{:?}", sock.to_string_lossy()));
    let text = run_probe(&s, &config, &py, &script)?;
    assert_eq!(text, format!("ERR {}", libc::EACCES), "{text}");
    let pair = "import socket, sys\n\
                    out = open(sys.argv[1], 'w')\n\
                    a, b = socket.socketpair()\n\
                    a.sendall(b'PAIR')\n\
                    c = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)\n\
                    out.write(repr(b.recv(8)) + ' FAMILY OK')\n\
                    out.close()\n";
    let text = run_probe(&s, &config, &py, pair)?;
    assert!(text.contains("PAIR"), "{text}");
    assert!(text.contains("FAMILY OK"), "{text}");
    Ok(())
}

/// The body of one datagram probe: `sendto` to a path, and the result
/// in the file.
fn sendto_script(target: &str) -> String {
    format!(
        "import socket, sys\n\
             out = open(sys.argv[1], 'w')\n\
             s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)\n\
             try:\n\
             \x20   n = s.sendto(b'PING', {target})\n\
             \x20   out.write('OK %d' % n)\n\
             except OSError as e:\n\
             \x20   out.write('ERR %d' % (e.errno or 0))\n\
             out.close()\n"
    )
}

/// A `sendto` to a socket that the allowlist names arrives: the
/// supervisor sends the payload itself.
#[test]
#[serial]
fn sendto_a_socket_on_the_list_arrives() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let sock = s.dir.join("notify.sock");
    let server = std::os::unix::net::UnixDatagram::bind(&sock)?;
    server.set_read_timeout(Some(Duration::from_secs(10)))?;
    let Some((config, py)) = python_sandbox(&s, vec![sock.clone()]) else {
        return Ok(());
    };
    let script = sendto_script(&format!("{:?}", sock.to_string_lossy()));
    let text = run_probe(&s, &config, &py, &script)?;
    assert_eq!(text, "OK 4", "{text}");
    let mut buf = [0u8; 8];
    let n = server.recv(&mut buf)?;
    assert_eq!(buf.get(..n), Some(b"PING".as_slice()));
    Ok(())
}

/// A `sendto` to a socket that the allowlist does not name gets
/// `EACCES`, and the message does not arrive. A datagram needs no
/// `connect`, so the control of `connect` alone would miss it.
#[test]
#[serial]
fn sendto_outside_the_list_gets_eacces() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let allowed = s.dir.join("allowed.sock");
    let denied = s.dir.join("denied.sock");
    let _keep = std::os::unix::net::UnixDatagram::bind(&allowed)?;
    let victim = std::os::unix::net::UnixDatagram::bind(&denied)?;
    victim.set_read_timeout(Some(Duration::from_millis(200)))?;
    let Some((config, py)) = python_sandbox(&s, vec![allowed]) else {
        return Ok(());
    };
    let script = sendto_script(&format!("{:?}", denied.to_string_lossy()));
    let text = run_probe(&s, &config, &py, &script)?;
    assert_eq!(text, format!("ERR {}", libc::EACCES), "{text}");
    let mut buf = [0u8; 8];
    assert!(
        victim.recv(&mut buf).is_err(),
        "the victim socket got a message"
    );
    Ok(())
}

/// `sendmsg` takes the same way as `sendto`: the address is in the
/// `struct msghdr`, and a path outside the list gets `EACCES`.
#[test]
#[serial]
fn sendmsg_outside_the_list_gets_eacces() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let allowed = s.dir.join("allowed.sock");
    let denied = s.dir.join("denied.sock");
    let _keep = std::os::unix::net::UnixDatagram::bind(&allowed)?;
    let victim = std::os::unix::net::UnixDatagram::bind(&denied)?;
    victim.set_read_timeout(Some(Duration::from_millis(200)))?;
    let Some((config, py)) = python_sandbox(&s, vec![allowed.clone()]) else {
        return Ok(());
    };
    // `sendmsg` of python takes a list of buffers, so the message has
    // two `iovec` entries.
    let script = format!(
        "import socket, sys\n\
             out = open(sys.argv[1], 'w')\n\
             s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)\n\
             def send(path):\n\
             \x20   return s.sendmsg([b'PI', b'NG'], [], 0, path)\n\
             try:\n\
             \x20   out.write('ALLOWED %d ' % send({allowed:?}))\n\
             except OSError as e:\n\
             \x20   out.write('ALLOWED ERR %d ' % (e.errno or 0))\n\
             try:\n\
             \x20   out.write('DENIED %d' % send({denied:?}))\n\
             except OSError as e:\n\
             \x20   out.write('DENIED ERR %d' % (e.errno or 0))\n\
             out.close()\n",
        allowed = allowed.to_string_lossy(),
        denied = denied.to_string_lossy(),
    );
    let text = run_probe(&s, &config, &py, &script)?;
    assert_eq!(
        text,
        format!("ALLOWED 4 DENIED ERR {}", libc::EACCES),
        "{text}"
    );
    let mut buf = [0u8; 8];
    assert!(
        victim.recv(&mut buf).is_err(),
        "the victim socket got a message"
    );
    Ok(())
}

/// Without a network namespace of its own the child shares the
/// abstract names of the host, so each abstract address is refused.
/// The `setup` configuration has `--network unrestricted`.
#[test]
#[serial]
fn an_abstract_address_is_refused_without_a_network_namespace() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let Some((config, py)) = python_sandbox(&s, Vec::new()) else {
        return Ok(());
    };
    assert_eq!(config.network, crate::NetworkMode::Unrestricted);
    let script = probe_script("SOCK_STREAM", "'\\0pent-test-abstract'");
    let text = run_probe(&s, &config, &py, &script)?;
    assert_eq!(text, format!("ERR {}", libc::EACCES), "{text}");
    let script = sendto_script("'\\0pent-test-abstract'");
    let text = run_probe(&s, &config, &py, &script)?;
    assert_eq!(text, format!("ERR {}", libc::EACCES), "{text}");
    Ok(())
}

/// With its own network namespace the child reaches its own abstract
/// socket, with `connect` and with `sendto`. The names of the host are
/// not in that namespace.
#[test]
#[serial]
fn an_abstract_address_works_in_a_private_network_namespace() -> TestResult {
    let Some(s) = setup()? else {
        return Ok(());
    };
    let Some((mut config, py)) = python_sandbox(&s, Vec::new()) else {
        return Ok(());
    };
    config.network = crate::NetworkMode::LocalhostOnly;
    let script = "import socket, sys, threading\n\
             out = open(sys.argv[1], 'w')\n\
             name = '\\0pent-own-abstract'\n\
             srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n\
             srv.bind(name); srv.listen(1)\n\
             def serve():\n\
             \x20   c, _ = srv.accept(); c.sendall(b'OWN'); c.close()\n\
             threading.Thread(target=serve, daemon=True).start()\n\
             c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n\
             c.settimeout(5)\n\
             try:\n\
             \x20   c.connect(name)\n\
             \x20   out.write('CONNECT ' + repr(c.recv(8)) + ' ')\n\
             except OSError as e:\n\
             \x20   out.write('CONNECT ERR %d ' % (e.errno or 0))\n\
             d = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)\n\
             d.bind('\\0pent-own-dgram-peer')\n\
             peer = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)\n\
             peer.settimeout(5)\n\
             try:\n\
             \x20   peer.sendto(b'PING', '\\0pent-own-dgram-peer')\n\
             \x20   out.write('SENDTO ' + repr(d.recv(8)))\n\
             except OSError as e:\n\
             \x20   out.write('SENDTO ERR %d' % (e.errno or 0))\n\
             out.close()\n";
    let text = run_probe(&s, &config, &py, script)?;
    assert_eq!(text, "CONNECT b'OWN' SENDTO b'PING'", "{text}");
    Ok(())
}
