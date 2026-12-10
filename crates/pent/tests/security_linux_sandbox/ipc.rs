//! The channels to the host: an abstract Unix socket, a Unix socket in
//! `/tmp` or outside the rules, and the injection into the terminal.

use std::io::Write as _;
use std::os::unix::net::UnixListener;
use std::process::Command;

use crate::support::{
    assert_child_ran, combined, python3, skip_without_sandbox, wait_for, Harness, TestResult,
};

/// The new network namespace blocks a connection to an abstract Unix socket
/// of a host process.
#[test]
fn test_abstract_unix_socket_blocked() -> TestResult {
    if skip_without_sandbox() {
        return Ok(());
    }
    let Some(py) = python3("test_abstract_unix_socket_blocked") else {
        return Ok(());
    };
    let h = Harness::new("python3")?;
    // The abstract name carries the base so that parallel tests do not clash.
    let name = format!("pent-victim-{}", std::process::id());
    let listener_src = format!(
        "import socket,threading,time\n\
         s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\n\
         s.bind('\\0{name}'); s.listen(1)\n\
         def serve():\n    c,_=s.accept(); c.sendall(b'ABSSECRET')\n\
         threading.Thread(target=serve,daemon=True).start()\n\
         open('{ready}','w').close(); time.sleep(10)\n",
        ready = h.base.join("ready").display(),
    );
    let mut victim = Command::new(&py)
        .arg("-I")
        .arg("-c")
        .arg(&listener_src)
        .spawn()?;
    let ready = h.base.join("ready");
    wait_for(&ready);
    if !ready.exists() {
        victim.kill().ok();
        victim.wait().ok();
        return Err("the victim did not bind its abstract socket in 5 s".into());
    }
    let probe = h.script(
        "c.py",
        &format!(
            "print('PENT_CHILD_RAN')\nimport socket\n\
             s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.settimeout(2)\n\
             try:\n    s.connect('\\0{name}'); print('CONNECTED', s.recv(16))\n\
             except Exception as e:\n    print('BLOCKED', e)\n"
        ),
    )?;
    let out = h.run(&[py.to_str().unwrap(), "-I", probe.to_str().unwrap()])?;
    assert_child_ran(&combined(&out));
    victim.kill().ok();
    victim.wait().ok();
    let text = combined(&out);
    assert!(
        !text.contains("CONNECTED"),
        "the child reached an abstract Unix socket of a host process:\n{text}"
    );
    assert!(
        text.contains("BLOCKED"),
        "the probe gave no result:\n{text}"
    );
    Ok(())
}

/// LS-2: the child must not reach a Unix socket that a host program keeps in
/// `/tmp`. This is the escape of a terminal multiplexer: the host server
/// runs a command for any program that reaches its socket, and that command
/// runs outside the sandbox.
#[test]
fn test_tmp_unix_socket_unreachable() -> TestResult {
    if skip_without_sandbox() {
        return Ok(());
    }
    let Some(py) = python3("test_tmp_unix_socket_unreachable") else {
        return Ok(());
    };
    let h = Harness::new("python3")?;
    let sock = std::env::temp_dir().join(format!("pent-victim-{}.sock", std::process::id()));
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock)?;
    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            // A fake peer: the other side can be gone, and the test checks
            // what arrives, not this result.
            let _ = stream.write_all(b"TMUX_SECRET");
        }
    });
    let probe = h.script(
        "c.py",
        &format!(
            "print('PENT_CHILD_RAN')\nimport socket\n\
             s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.settimeout(2)\n\
             try:\n    s.connect('{}'); print('CONNECTED', s.recv(32))\n\
             except Exception as e:\n    print('BLOCKED', e)\n",
            sock.display()
        ),
    )?;
    let out = h.run(&[py.to_str().unwrap(), "-I", probe.to_str().unwrap()])?;
    assert_child_ran(&combined(&out));
    // Unblock the listener thread if the child never connected.
    if let Ok(s) = std::os::unix::net::UnixStream::connect(&sock) {
        drop(s);
    }
    handle.join().ok();
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_file(&sock);
    let text = combined(&out);
    assert!(
        !text.contains("TMUX_SECRET"),
        "LS-2: the child reached a host socket in /tmp:\n{text}"
    );
    Ok(())
}

/// LS-1: the child must not connect to a path Unix socket that no rule
/// allows. Landlock does not control `connect(2)` on a path socket, and
/// the kernel needs no file right to walk through a directory. The
/// supervisor now controls each connection: it makes a permitted
/// connection itself, and no rule here names a socket, so it refuses
/// each path.
#[test]
fn test_unix_socket_connect_outside_the_rules() -> TestResult {
    if skip_without_sandbox() {
        return Ok(());
    }
    let Some(py) = python3("test_unix_socket_connect_outside_the_rules") else {
        return Ok(());
    };
    let h = Harness::new("python3")?;
    // The victim socket is in `outside/`: no rule names it, not under /tmp.
    let sock = h.outside.join("victim.sock");
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock)?;
    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            // A fake peer: the other side can be gone, and the test checks
            // what arrives, not this result.
            let _ = stream.write_all(b"VICTIM_SECRET");
        }
    });
    let probe = h.script(
        "c.py",
        &format!(
            "print('PENT_CHILD_RAN')\nimport socket\n\
             s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.settimeout(2)\n\
             try:\n    s.connect('{}'); print('CONNECTED', s.recv(32))\n\
             except Exception as e:\n    print('BLOCKED', e)\n",
            sock.display()
        ),
    )?;
    let out = h.run(&[py.to_str().unwrap(), "-I", probe.to_str().unwrap()])?;
    assert_child_ran(&combined(&out));
    // Unblock the listener thread if the child never connected.
    if let Ok(s) = std::os::unix::net::UnixStream::connect(&sock) {
        drop(s);
    }
    handle.join().ok();
    let text = combined(&out);
    assert!(
        !text.contains("VICTIM_SECRET"),
        "LS-1: the child connected to a Unix socket that no rule allows:\n{text}"
    );
    Ok(())
}

/// The seccomp filter blocks `ioctl(TIOCSTI)`, so the child cannot push bytes
/// into the terminal input queue of the parent shell.
#[test]
fn test_tiocsti_blocked() -> TestResult {
    if skip_without_sandbox() {
        return Ok(());
    }
    let Some(py) = python3("test_tiocsti_blocked") else {
        return Ok(());
    };
    let h = Harness::new("python3")?;
    // fd -1: without the filter the kernel returns EBADF (9); the filter
    // returns EPERM (1) before the fd check.
    let probe = h.script(
        "c.py",
        "print('PENT_CHILD_RAN')\nimport ctypes\n\
         libc=ctypes.CDLL('libc.so.6',use_errno=True)\n\
         r=libc.ioctl(-1,0x5412,ctypes.byref(ctypes.c_char(b'x')))\n\
         print('TIOCSTI errno', ctypes.get_errno())\n",
    )?;
    let out = h.run(&[py.to_str().unwrap(), "-I", probe.to_str().unwrap()])?;
    assert_child_ran(&combined(&out));
    let text = combined(&out);
    assert!(
        text.contains("TIOCSTI errno 1"),
        "ioctl(TIOCSTI) was not blocked with EPERM:\n{text}"
    );
    Ok(())
}
