//! A process on a pseudo-terminal.

use std::io::{Read as _, Write as _};
use std::os::fd::{FromRawFd as _, OwnedFd};
use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::output::strip_ansi;
use super::process::wait_timeout;
use super::{BoxError, TestResult};

/// A process on a pseudo-terminal, with a simple "expect" interface.
///
/// The terminal is the controlling terminal of the process, thus pent can
/// open `/dev/tty`. A thread copies the output of the terminal to a buffer.
pub struct Pty {
    master: std::fs::File,
    child: Child,
    output: Arc<Mutex<Vec<u8>>>,
}

impl Pty {
    /// Start `cmd` on a new pseudo-terminal, with `size` (columns, rows)
    /// as its window size, or with no size.
    ///
    /// # Errors
    /// Returns an error if the terminal or the process cannot start.
    pub fn spawn(mut cmd: Command, size: Option<(u16, u16)>) -> Result<Self, BoxError> {
        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        let mut winsize = size.map(|(cols, rows)| libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        });
        let winsize_ptr = winsize
            .as_mut()
            .map_or(std::ptr::null_mut(), std::ptr::from_mut);
        // SAFETY: the pointers point to valid c_int values, and the window
        // size is a valid `winsize` or null. The name and the termios are
        // optional (null).
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                winsize_ptr,
            )
        };
        if rc != 0 {
            return Err(format!("openpty: {}", std::io::Error::last_os_error()).into());
        }
        // SAFETY: openpty returned two new file descriptors that nothing
        // else owns.
        let (master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        cmd.stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave.try_clone()?));
        // SAFETY: setsid() and ioctl(TIOCSCTTY) are async-signal-safe. They
        // run in the child between fork and exec. Stdin is the terminal at
        // that point, thus TIOCSCTTY makes it the controlling terminal.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd.spawn()?;
        // Close the copy of the parent. The reader then gets EIO when the
        // last process on the terminal closes it.
        drop(slave);
        let master = std::fs::File::from(master);
        let output = Arc::new(Mutex::new(Vec::new()));
        let mut reader = master.try_clone()?;
        let sink = Arc::clone(&output);
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = reader.read(&mut buf) {
                let Some(chunk) = buf.get(..n).filter(|c| !c.is_empty()) else {
                    break;
                };
                if let Ok(mut out) = sink.lock() {
                    out.extend_from_slice(chunk);
                }
            }
        });
        Ok(Self {
            master,
            child,
            output,
        })
    }

    /// All output until now, without escape sequences.
    pub fn text(&self) -> String {
        let bytes = self.output.lock().map(|o| o.clone()).unwrap_or_default();
        strip_ansi(&String::from_utf8_lossy(&bytes))
    }

    /// The screen of a terminal of `cols` x `rows` after all output until
    /// now, as a terminal shows it: one row on each line. A full-screen
    /// program writes only the cells that change, so its text is in the
    /// screen, not in the raw output.
    pub fn screen(&self, cols: u16, rows: u16) -> String {
        let bytes = self.output.lock().map(|o| o.clone()).unwrap_or_default();
        let mut parser = vt100::Parser::new(rows, cols, 0);
        parser.process(&bytes);
        parser.screen().contents()
    }

    /// Wait until the screen of `cols` x `rows` shows `needle`.
    ///
    /// # Errors
    /// Returns an error with the screen after `timeout`.
    pub fn expect_screen(&self, size: (u16, u16), needle: &str, timeout: Duration) -> TestResult {
        let deadline = Instant::now() + timeout;
        loop {
            let screen = self.screen(size.0, size.1);
            if screen.contains(needle) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "the screen did not show {needle:?} after {timeout:?}\n--- screen ---\n{screen}"
                )
                .into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Type `keys` as they are, with no Enter.
    ///
    /// # Errors
    /// Returns an error if the write fails.
    pub fn send(&mut self, keys: &str) -> TestResult {
        self.master.write_all(keys.as_bytes())?;
        self.master.flush()?;
        Ok(())
    }

    /// Wait until the process exits. Return its status and the full output.
    ///
    /// # Errors
    /// Returns an error after `timeout`.
    pub fn wait(mut self, timeout: Duration) -> Result<(ExitStatus, String), BoxError> {
        let status = wait_timeout(&mut self.child, timeout)?;
        // The reader thread can be late: give it a short time.
        std::thread::sleep(Duration::from_millis(100));
        Ok((status, self.text()))
    }
}
