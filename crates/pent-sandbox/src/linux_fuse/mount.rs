//! The mount of `/dev/fuse` in the child, with no allocation, so that a
//! `pre_exec` hook can call it.

use std::ffi::CStr;
use std::os::fd::RawFd;

/// Open `/dev/fuse` and mount it on `target`, with `uid` and `gid` as the
/// owner of the mount. Returns the descriptor of `/dev/fuse` (with
/// `O_CLOEXEC`), which the caller sends to the server.
///
/// After the server runs, the caller must `stat` the mount root one time
/// (see the module documentation).
///
/// The caller must be in a user namespace and a mount namespace that it
/// owns: the kernel refuses a descriptor that another user namespace
/// opened. Async-signal-safe.
///
/// # Safety
/// `target` must name a directory. The function calls only `open`, `mount`
/// and `close`.
///
/// # Errors
/// Returns the OS error of `open(2)` or `mount(2)`.
pub(crate) unsafe fn mount_fuse(target: &CStr, uid: u32, gid: u32) -> std::io::Result<RawFd> {
    // SAFETY: a static NUL-terminated path.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe { libc::open(c"/dev/fuse".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut opts = OptionBuf::new();
    opts.push(b"fd=");
    opts.push_num(u32::try_from(fd).unwrap_or_default(), 10);
    opts.push(b",rootmode=40000,user_id=");
    opts.push_num(uid, 10);
    opts.push(b",group_id=");
    opts.push_num(gid, 10);
    // SAFETY: each pointer is a NUL-terminated string that lives until the
    // call returns: `OptionBuf` keeps a NUL byte after its text.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ret = unsafe {
        libc::mount(
            c"pent".as_ptr(),
            target.as_ptr(),
            c"fuse".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            opts.as_ptr().cast(),
        )
    };
    if ret != 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: `fd` is a descriptor that this function opened.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::close(fd) };
        return Err(err);
    }
    Ok(fd)
}

/// The text of the mount options, made with no allocation. The buffer
/// always ends with a NUL byte; text that does not fit is cut.
pub(super) struct OptionBuf {
    pub(super) buf: [u8; 96],
    pub(super) len: usize,
}

impl OptionBuf {
    pub(super) fn new() -> Self {
        Self {
            buf: [0; 96],
            len: 0,
        }
    }

    pub(super) fn push(&mut self, bytes: &[u8]) {
        for b in bytes {
            // Keep the last byte for the NUL.
            if self.len.saturating_add(1) >= self.buf.len() {
                return;
            }
            if let Some(slot) = self.buf.get_mut(self.len) {
                *slot = *b;
                self.len = self.len.saturating_add(1);
            }
        }
    }

    /// Push `n` in the base `radix` (2 to 10).
    pub(super) fn push_num(&mut self, mut n: u32, radix: u32) {
        let radix = radix.clamp(2, 10);
        // `u32::MAX` has 32 digits in base 2.
        let mut digits = [0u8; 32];
        let mut i = digits.len();
        loop {
            i = i.saturating_sub(1);
            if let Some(d) = digits.get_mut(i) {
                // `n % radix` is less than 10, so the cast is exact.
                #[allow(clippy::cast_possible_truncation)]
                let digit = (n % radix) as u8;
                *d = b'0'.saturating_add(digit);
            }
            n /= radix;
            if n == 0 || i == 0 {
                break;
            }
        }
        let tail = digits.get(i..).unwrap_or_default();
        self.push(tail);
    }

    pub(super) fn as_ptr(&self) -> *const u8 {
        self.buf.as_ptr()
    }

    #[cfg(test)]
    pub(super) fn text(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or_default()
    }
}
