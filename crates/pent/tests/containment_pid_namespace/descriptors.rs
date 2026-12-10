//! A descriptor that pent inherits does not reach the command.

use std::os::fd::AsRawFd as _;
use std::os::unix::process::CommandExt as _;
use std::process::Stdio;

use crate::common::e2e::{stdout, TestEnv, TestResult};
use crate::support::{assert_ran, ready, text, RAN};

/// A descriptor that pent inherits does not reach the command. The
/// supervisor of the PID namespace closes each descriptor above the
/// standard streams, so a file that the caller of pent left open is no
/// route around Landlock and FUSE.
#[test]
fn an_inherited_descriptor_does_not_reach_the_command() -> TestResult {
    let test = "an_inherited_descriptor_does_not_reach_the_command";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let secret = env.root.join("outside-secret");
    std::fs::write(&secret, "PENT_INHERITED_SECRET")?;
    std::fs::write(env.ws.join("allowed.txt"), "PENT_ALLOWED_DATA")?;
    let file = std::fs::File::open(&secret)?;
    let raw = file.as_raw_fd();
    let mut cmd = env.command(&[
        "run",
        "-w",
        "--key",
        "sh",
        "--",
        "sh",
        "-c",
        // `cat 0<&3` reads the inherited descriptor itself.
        // `/proc/self/fd/3` is a second open of the path, which Landlock
        // checks, so the test must not use it.
        &format!("echo {RAN}; cat allowed.txt; cat 0<&3 2>&1"),
    ]);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    // SAFETY: `dup2` and `fcntl` are async-signal-safe and take integers.
    // They run in the child between `fork` and `exec`.
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(raw, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = cmd.output()?;
    let all = assert_ran(&out);
    // The second positive control: the same descriptor, without pent,
    // does give the secret. Without it a broken `pre_exec` would pass.
    let mut bare = std::process::Command::new("sh");
    bare.arg("-c").arg("cat 0<&3").stdin(Stdio::null());
    // SAFETY: as above.
    unsafe {
        bare.pre_exec(move || {
            if libc::dup2(raw, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let control = bare.output()?;
    drop(file);
    assert!(
        stdout(&control).contains("PENT_INHERITED_SECRET"),
        "the descriptor never held the secret, so the test proves nothing: {}",
        text(&control)
    );
    assert!(
        all.contains("PENT_ALLOWED_DATA"),
        "the command could not read its workspace, so the test proves nothing:\n{all}"
    );
    assert!(
        !all.contains("PENT_INHERITED_SECRET"),
        "the command read a file through a descriptor that pent inherited:\n{all}"
    );
    Ok(())
}
