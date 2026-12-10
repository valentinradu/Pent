//! The raw helpers of the `pre_exec` hook and of the supervisors. Each one
//! is async-signal-safe: it makes no allocation and takes no lock.

/// Write a static message to the error output. Async-signal-safe.
pub(crate) fn write_stderr_static(msg: &'static [u8]) {
    // SAFETY: write(2) on fd 2 with a static buffer is async-signal-safe.
    // The result is ignored because no other channel for the error exists.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        libc::write(libc::STDERR_FILENO, msg.as_ptr().cast(), msg.len());
    }
}

/// Return the last OS error. `std::io::Error::last_os_error` does not
/// allocate, so this is async-signal-safe.
pub(super) fn last_err(msg: &'static [u8]) -> std::io::Error {
    let err = std::io::Error::last_os_error();
    write_stderr_static(msg);
    err
}

/// Write all of `buf` to `fd`. Retries on EINTR and on a short write.
/// Async-signal-safe.
pub(super) fn write_all_fd(fd: libc::c_int, mut buf: &[u8]) -> std::io::Result<()> {
    while !buf.is_empty() {
        // SAFETY: `buf` is a valid slice for `buf.len()` bytes.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(std::io::Error::from_raw_os_error(libc::EIO));
        }
        buf = buf.get(n.unsigned_abs()..).unwrap_or_default();
    }
    Ok(())
}

/// Open `path` for writing and write all of `buf` to it. Async-signal-safe.
pub(crate) fn write_proc_file(path: &std::ffi::CStr, buf: &[u8]) -> std::io::Result<()> {
    // SAFETY: `path` is a valid NUL-terminated string.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let result = write_all_fd(fd, buf);
    // SAFETY: `fd` is a file descriptor that this function opened.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::close(fd) };
    result
}

/// Mark all file descriptors from 3 up as close-on-exec, so that file
/// descriptors of the embedding program that are not `O_CLOEXEC` do not leak
/// into the child. The socket pairs and the ruleset stay usable until `exec`.
/// Async-signal-safe.
pub(super) fn cloexec_inherited_fds() {
    const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
    // SAFETY: close_range(2) with integer arguments only.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ret = unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, CLOSE_RANGE_CLOEXEC) };
    if ret == 0 {
        return;
    }
    // Fallback for kernels before 5.11 (only possible with `no_enforcement`,
    // because Landlock ABI v3 needs Linux 6.2).
    for fd in 3..4096 {
        // SAFETY: fcntl(2) on a number; EBADF for a closed number is harmless.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
}

/// Close every inherited descriptor above the standard three, except
/// the descriptors in `keep`, which must be in ascending order.
///
/// A supervisor must not keep the error pipe of `Command::spawn` open: the
/// parent reads that pipe until every copy of it is closed, and it holds
/// the spawn until then. Async-signal-safe.
pub(super) fn close_inherited_fds(keep: &[libc::c_int]) {
    let mut ok = true;
    let mut first: libc::c_int = 3;
    for last in keep
        .iter()
        .map(|k| k.saturating_sub(1))
        .chain(std::iter::once(i32::MAX))
    {
        if first <= last {
            // SAFETY: close_range(2) with integer arguments only.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let ret =
                unsafe { libc::syscall(libc::SYS_close_range, first as u32, last as u32, 0u32) };
            ok = ok && ret == 0;
        }
        first = last.saturating_add(2).max(first);
    }
    if ok {
        return;
    }
    for fd in 3..4096 {
        if keep.contains(&fd) {
            continue;
        }
        // SAFETY: close(2) on a number; EBADF for a closed number is
        // harmless.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::close(fd) };
    }
}

/// End this process like the wait status `status`. Async-signal-safe; it
/// never returns.
pub(super) fn exit_like(status: libc::c_int) -> ! {
    if libc::WIFEXITED(status) {
        // SAFETY: _exit(2) with an integer argument.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::_exit(libc::WEXITSTATUS(status)) };
    }
    if libc::WIFSIGNALED(status) {
        let sig = libc::WTERMSIG(status);
        // SAFETY: a zeroed `sigaction` is a valid, empty structure. The
        // default action must apply, and the signal must not be blocked,
        // so that `raise` ends this process with the same reason.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let mut act: libc::sigaction = std::mem::zeroed();
            act.sa_sigaction = libc::SIG_DFL;
            libc::sigemptyset(&raw mut act.sa_mask);
            libc::sigaction(sig, &raw const act, std::ptr::null_mut());
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&raw mut set);
            libc::sigaddset(&raw mut set, sig);
            libc::sigprocmask(libc::SIG_UNBLOCK, &raw const set, std::ptr::null_mut());
            libc::raise(sig);
            // `raise` returned, so the default action does not end this
            // process. Use the convention of the shell.
            libc::_exit(128_i32.saturating_add(sig));
        }
    }
    // SAFETY: _exit(2) with an integer argument.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::_exit(1) };
}

/// Read all of `buf` from `fd`. Returns the number of bytes.
/// Async-signal-safe.
pub(super) fn read_all_fd(fd: libc::c_int, buf: &mut [u8]) -> usize {
    let mut filled = 0usize;
    while filled < buf.len() {
        let Some(rest) = buf.get_mut(filled..) else {
            break;
        };
        // SAFETY: `rest` is a valid, writable slice of `rest.len()` bytes.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let n = unsafe { libc::read(fd, rest.as_mut_ptr().cast(), rest.len()) };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if n == 0 {
            break;
        }
        filled = filled.saturating_add(n.unsigned_abs());
    }
    filled
}
