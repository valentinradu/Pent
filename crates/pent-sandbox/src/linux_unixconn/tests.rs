use super::call::sockaddr_un;
use super::socket::{parse_fdinfo_flags, parse_socket_inode, parse_unix_table, socket_kind};
use super::*;
use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixDatagram, UnixListener};
use std::path::{Path, PathBuf};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn fdinfo_flags_are_octal() {
    assert_eq!(
        parse_fdinfo_flags("pos:\t0\nflags:\t02000002\n"),
        Some(0o2000002)
    );
    assert_eq!(parse_fdinfo_flags("flags:\t0\n"), Some(0));
    assert_eq!(parse_fdinfo_flags("pos:\t0\n"), None);
}

#[test]
fn socket_inode_comes_from_the_link() {
    assert_eq!(parse_socket_inode("socket:[12345]"), Some(12345));
    assert_eq!(parse_socket_inode("/etc/passwd"), None);
    assert_eq!(parse_socket_inode("pipe:[7]"), None);
}

#[test]
fn unix_table_gives_the_socket_type() {
    let text = "Num       RefCount Protocol Flags    Type St Inode Path\n\
                    ffff0000: 00000002 00000000 00010000 0001 01 4242 /run/a.sock\n\
                    ffff0001: 00000002 00000000 00000000 0002 01 4243\n";
    assert_eq!(parse_unix_table(text, 4242), Some(libc::SOCK_STREAM));
    assert_eq!(parse_unix_table(text, 4243), Some(libc::SOCK_DGRAM));
    assert_eq!(parse_unix_table(text, 9999), None);
}

#[test]
fn the_kind_of_our_own_socket_is_correct() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("s");
    let listener = UnixListener::bind(&path)?;
    let tid = std::process::id();
    let kind = socket_kind(tid, listener.as_raw_fd());
    assert_eq!(kind, Some(libc::SOCK_STREAM), "{kind:?}");
    let dgram = UnixDatagram::unbound()?;
    assert_eq!(socket_kind(tid, dgram.as_raw_fd()), Some(libc::SOCK_DGRAM));
    Ok(())
}

#[test]
fn the_policy_never_takes_a_socket_in_the_files_of_pent() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = std::fs::canonicalize(tmp.path())?;
    let pent = dir.join("pent");
    std::fs::create_dir(&pent)?;
    let socket = pent.join("pentd.sock");
    let _pentd = UnixListener::bind(&socket)?;
    let other = dir.join("other.sock");
    let _other = UnixListener::bind(&other)?;
    // A link outside the files of pent points into them.
    std::os::unix::fs::symlink(&socket, dir.join("link.sock"))?;
    let paths = [socket.clone(), dir.join("link.sock"), other.clone()];
    let policy = UnixPolicy::new(&paths, AbstractNames::Private, std::slice::from_ref(&pent));
    assert_eq!(
        policy.decide(&UnixAddr::Path(socket.clone())),
        UnixDecision::Refuse
    );
    assert_eq!(
        policy.decide(&UnixAddr::Path(dir.join("link.sock"))),
        UnixDecision::Refuse
    );
    // The positive control: the other socket stays allowed.
    assert_eq!(
        policy.decide(&UnixAddr::Path(other.clone())),
        UnixDecision::Perform(other)
    );
    Ok(())
}

#[test]
fn the_policy_compares_canonical_paths() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = std::fs::canonicalize(tmp.path())?;
    let real = dir.join("real.sock");
    let _listener = UnixListener::bind(&real)?;
    std::os::unix::fs::symlink(&real, dir.join("link.sock"))?;
    let policy = UnixPolicy::new(std::slice::from_ref(&real), AbstractNames::Private, &[]);
    let perform = UnixDecision::Perform(real.clone());
    assert_eq!(policy.decide(&UnixAddr::Path(real.clone())), perform);
    assert_eq!(
        policy.decide(&UnixAddr::Path(dir.join("link.sock"))),
        perform
    );
    assert_eq!(
        policy.decide(&UnixAddr::Path(dir.join("other.sock"))),
        UnixDecision::Refuse
    );
    // A path that does not exist yet matches nothing.
    let pending = UnixPolicy::new(&[dir.join("missing.sock")], AbstractNames::Private, &[]);
    assert_eq!(
        pending.decide(&UnixAddr::Path(dir.join("missing.sock"))),
        UnixDecision::Refuse
    );
    Ok(())
}

/// A relative path names a socket in the working directory of the
/// program, not of pent: the supervisor joins it to the directory of
/// the task, and the policy refuses a path that stays relative.
#[test]
fn a_relative_path_is_seen_from_the_task() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = std::fs::canonicalize(tmp.path())?;
    let sock = dir.join("app.sock");
    let _listener = UnixListener::bind(&sock)?;
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .current_dir(&dir)
        .spawn()?;
    let seen = UnixAddr::Path(PathBuf::from("app.sock")).seen_from(child.id());
    // The test owns the child; a failure means that it ended already.
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(seen, UnixAddr::Path(sock.clone()));
    let policy = UnixPolicy::new(std::slice::from_ref(&sock), AbstractNames::Private, &[]);
    assert_eq!(policy.decide(&seen), UnixDecision::Perform(sock.clone()));
    let relative = UnixAddr::Path(PathBuf::from("app.sock"));
    assert_eq!(policy.decide(&relative), UnixDecision::Refuse);
    assert_eq!(policy.askable(&relative), None);
    Ok(())
}

/// A question may ask only for a socket path that exists, that is not
/// below a forbidden directory (the runtime directory of pent), and
/// that is not a never-ask socket (a resolver socket). It asks with
/// the canonical path.
#[test]
fn a_question_asks_only_for_an_existing_path_outside_pent() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = std::fs::canonicalize(tmp.path())?;
    let runtime = dir.join("pent");
    std::fs::create_dir(&runtime)?;
    let open = dir.join("open.sock");
    let resolver = dir.join("resolver.sock");
    let inside = runtime.join("pentd.sock");
    let _listeners = [
        UnixListener::bind(&open)?,
        UnixListener::bind(&resolver)?,
        UnixListener::bind(&inside)?,
    ];
    std::os::unix::fs::symlink(&open, dir.join("link.sock"))?;
    let resolver_text = resolver.to_str().ok_or("the path is not UTF-8")?;
    let policy = UnixPolicy::new(&[], AbstractNames::Private, std::slice::from_ref(&runtime))
        .with_never_ask(&[resolver_text]);
    let ask = |p: &Path| policy.askable(&UnixAddr::Path(p.to_path_buf()));
    assert_eq!(ask(&open), Some(open.clone()));
    assert_eq!(ask(&dir.join("link.sock")), Some(open.clone()));
    assert_eq!(ask(&resolver), None);
    assert_eq!(ask(&inside), None);
    assert_eq!(ask(&dir.join("missing.sock")), None);
    assert_eq!(policy.askable(&UnixAddr::Abstract("own".into())), None);

    // A forbidden directory named through a link covers its target:
    // the policy compares canonical paths.
    std::os::unix::fs::symlink(&runtime, dir.join("runtime-link"))?;
    let linked = UnixPolicy::new(
        std::slice::from_ref(&inside),
        AbstractNames::Private,
        &[dir.join("runtime-link")],
    );
    assert_eq!(linked.askable(&UnixAddr::Path(inside.clone())), None);
    assert_eq!(
        linked.decide(&UnixAddr::Path(inside.clone())),
        UnixDecision::Refuse
    );
    Ok(())
}

/// An abstract name follows the network namespace of the child, not
/// the allowlist of the paths.
#[test]
fn the_policy_permits_an_abstract_name_in_a_private_namespace() {
    let name = UnixAddr::Abstract("own".into());
    let private = UnixPolicy::new(&[], AbstractNames::Private, &[]);
    assert_eq!(private.decide(&name), UnixDecision::Child);
    let shared = UnixPolicy::new(&[], AbstractNames::Shared, &[]);
    assert_eq!(shared.decide(&name), UnixDecision::Refuse);
}

/// `sendmmsg(2)` carries several messages, so the supervisor refuses a
/// path address, also one that the profile names. An abstract address
/// keeps the answer of the policy.
#[test]
fn sendmmsg_refuses_each_path() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = std::fs::canonicalize(tmp.path())?;
    let real = dir.join("real.sock");
    let _listener = UnixListener::bind(&real)?;
    let policy = UnixPolicy::new(std::slice::from_ref(&real), AbstractNames::Private, &[]);
    assert_eq!(
        policy.decide_many(&UnixAddr::Path(real)),
        UnixDecision::Refuse
    );
    assert_eq!(
        policy.decide_many(&UnixAddr::Abstract("own".into())),
        UnixDecision::Child
    );
    Ok(())
}

/// The supervisor sends the payload of the child to a socket that the
/// profile names, and gives the byte count back.
#[test]
fn the_supervisor_sends_a_datagram() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let path = std::fs::canonicalize(tmp.path())?.join("d.sock");
    let server = UnixDatagram::bind(&path)?;
    server.set_read_timeout(Some(Duration::from_secs(5)))?;
    // A datagram socket of this process stands for the socket of the
    // child: only its kind matters.
    let client = UnixDatagram::unbound()?;
    let sent = send_for_child(
        std::process::id(),
        client.as_raw_fd(),
        None,
        &path,
        b"HELLO",
        0,
        CONNECT_LIMIT,
    );
    assert_eq!(sent, Ok(5), "{sent:?}");
    let mut buf = [0u8; 8];
    let n = server.recv(&mut buf)?;
    assert_eq!(buf.get(..n), Some(b"HELLO".as_slice()));
    Ok(())
}

/// A send to a path with no socket gives the error of the kernel.
#[test]
fn a_send_to_a_missing_socket_fails() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let path = std::fs::canonicalize(tmp.path())?.join("none.sock");
    let client = UnixDatagram::unbound()?;
    let sent = send_for_child(
        std::process::id(),
        client.as_raw_fd(),
        None,
        &path,
        b"x",
        0,
        CONNECT_LIMIT,
    );
    assert_eq!(sent, Err(libc::ENOENT), "{sent:?}");
    Ok(())
}

#[test]
fn the_supervisor_connects_a_stream_socket() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let path = std::fs::canonicalize(tmp.path())?.join("s");
    let listener = UnixListener::bind(&path)?;
    let server = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            // A fake peer: the other side can be gone, and the test checks
            // what arrives, not this result.
            let _ = stream.write_all(b"HELLO");
        }
    });
    // A stream socket of this process stands for the socket of the
    // child: only its kind matters.
    let client = UnixListener::bind(tmp.path().join("client"))?;
    let flags = FdFlags::default();
    let pinned = match PinnedSocket::open(&path) {
        Ok(pinned) => pinned,
        Err(e) => return Err(format!("the pin failed with {e}").into()),
    };
    let fd = connect_for_child(
        std::process::id(),
        client.as_raw_fd(),
        None,
        &pinned,
        flags,
        CONNECT_LIMIT,
    );
    let fd = match fd {
        Ok(fd) => fd,
        Err(e) => return Err(format!("connect failed with {e}").into()),
    };
    let mut stream = std::os::unix::net::UnixStream::from(fd);
    let mut buf = [0u8; 5];
    stream.read_exact(&mut buf)?;
    assert_eq!(&buf, b"HELLO");
    server.join().map_err(|_| "the server thread failed")?;
    Ok(())
}

/// Serve one client of `listener` with `reply` in a thread.
fn serve_once(listener: UnixListener, reply: &'static [u8]) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            // The client reads the reply; a client that went away is
            // the failure of the test, not of the server.
            let _ = stream.write_all(reply);
        }
    })
}

/// The pin holds the socket that the decision named: a directory that
/// becomes a link to another socket after the pin changes nothing.
#[test]
fn a_pinned_socket_keeps_its_target_after_a_swap_of_the_path() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = std::fs::canonicalize(tmp.path())?;
    std::fs::create_dir(root.join("d"))?;
    std::fs::create_dir(root.join("evil"))?;
    let path = root.join("d/s");
    let good = serve_once(UnixListener::bind(&path)?, b"GOOD!");
    let evil = UnixListener::bind(root.join("evil/s"))?;
    evil.set_nonblocking(true)?;
    let pinned = match PinnedSocket::open(&path) {
        Ok(pinned) => pinned,
        Err(e) => return Err(format!("the pin failed with {e}").into()),
    };
    // The swap while the question waits.
    std::fs::rename(root.join("d"), root.join("d.old"))?;
    std::os::unix::fs::symlink(root.join("evil"), root.join("d"))?;
    let client = UnixListener::bind(root.join("client"))?;
    let fd = connect_for_child(
        std::process::id(),
        client.as_raw_fd(),
        None,
        &pinned,
        FdFlags::default(),
        CONNECT_LIMIT,
    );
    let Ok(fd) = fd else {
        return Err(format!("connect failed with {fd:?}").into());
    };
    assert!(evil.accept().is_err(), "the swap reached the other socket");
    let mut stream = std::os::unix::net::UnixStream::from(fd);
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut buf = [0u8; 5];
    stream.read_exact(&mut buf)?;
    assert_eq!(&buf, b"GOOD!");
    good.join().map_err(|_| "the server thread failed")?;
    Ok(())
}

#[test]
fn a_pin_refuses_a_link_in_the_path_and_a_file_that_is_no_socket() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = std::fs::canonicalize(tmp.path())?;
    std::fs::create_dir(root.join("real"))?;
    let _listener = UnixListener::bind(root.join("real/s"))?;
    std::os::unix::fs::symlink(root.join("real"), root.join("link"))?;
    std::os::unix::fs::symlink(root.join("real/s"), root.join("s-link"))?;
    std::fs::write(root.join("file"), "x")?;
    assert!(PinnedSocket::open(&root.join("real/s")).is_ok());
    assert_eq!(
        PinnedSocket::open(&root.join("link/s")).err(),
        Some(libc::EACCES)
    );
    // `O_PATH | O_NOFOLLOW` opens the link itself, which is no socket.
    assert_eq!(
        PinnedSocket::open(&root.join("s-link")).err(),
        Some(libc::ECONNREFUSED)
    );
    assert_eq!(
        PinnedSocket::open(&root.join("file")).err(),
        Some(libc::ECONNREFUSED)
    );
    Ok(())
}

#[test]
fn a_path_that_is_too_long_is_refused() {
    let long = PathBuf::from(format!("/tmp/{}", "x".repeat(200)));
    assert_eq!(sockaddr_un(&long).err(), Some(libc::ENAMETOOLONG));
}
