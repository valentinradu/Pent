//! The shared helpers of the tests of the PID namespace: the marker of
//! a probe, a victim process of the host, and a script that writes a beat.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use crate::common;
use crate::common::e2e::{have_tools, sandbox_ready, stderr, stdout, TestEnv};

/// The marker that each probe prints first.
pub(crate) const RAN: &str = "PENT_CHILD_RAN";

pub(crate) fn ready(test: &str) -> bool {
    have_tools(test, &["sh", "python3"]) && sandbox_ready(test)
}

pub(crate) fn text(out: &Output) -> String {
    format!("{}{}", stdout(out), stderr(out))
}

#[track_caller]
pub(crate) fn assert_ran(out: &Output) -> String {
    let all = text(out);
    assert!(
        all.contains(RAN),
        "the child did not run, so the test proves nothing:\n{all}"
    );
    all
}

/// Wait up to five seconds for `path` to appear.
pub(crate) fn wait_for(path: &Path) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !path.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    path.exists()
}

/// A host process of the same user. It writes its own PID to `pid_file`
/// and then changes `beat` every 100 milliseconds, so a test can see that
/// it still runs.
pub(crate) struct HostVictim {
    child: Child,
    /// The PID of the victim in the PID namespace of the test.
    pub(crate) pid: u32,
    /// The file that the victim changes while it runs.
    beat: PathBuf,
}

impl HostVictim {
    pub(crate) fn start(
        env: &TestEnv,
        python: &Path,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let pid_file = env.root.join("victim.pid");
        let beat = env.root.join("victim.beat");
        let src = format!(
            "import os, time\n\
             open({p:?},'w').write(str(os.getpid()))\n\
             for i in range(600):\n\
             \x20   open({b:?},'w').write(str(i))\n\
             \x20   time.sleep(0.1)\n",
            p = pid_file.display().to_string(),
            b = beat.display().to_string(),
        );
        let child = Command::new(python)
            .arg("-I")
            .arg("-c")
            .arg(&src)
            .arg("PENT_VICTIM_ARGUMENT")
            .env("PENT_VICTIM_ENVIRONMENT", "1")
            .stdin(Stdio::null())
            .spawn()?;
        if !wait_for(&pid_file) {
            return Err("the host victim did not start".into());
        }
        let pid = std::fs::read_to_string(&pid_file)?
            .trim()
            .parse()
            .unwrap_or_else(|_| child.id());
        Ok(Self { child, pid, beat })
    }

    /// True when the victim still runs.
    ///
    /// The first test is the wait status: a victim that a signal ended
    /// has one. The second test is the file that the victim changes
    /// every 100 milliseconds. A loaded machine makes the victim slow,
    /// so the wait is 30 seconds, not one step.
    pub(crate) fn still_runs(&mut self) -> bool {
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            return false;
        }
        let first = std::fs::read_to_string(&self.beat).unwrap_or_default();
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return false;
            }
            if std::fs::read_to_string(&self.beat).unwrap_or_default() != first {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }
}

impl Drop for HostVictim {
    fn drop(&mut self) {
        // The child can have ended already.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Write the script of a background process that changes `beat` every
/// 100 milliseconds for 30 seconds. Return the path of the script.
pub(crate) fn write_beat(env: &TestEnv, beat: &Path) -> std::io::Result<PathBuf> {
    let path = env.ws.join("beat.sh");
    std::fs::write(
        &path,
        format!(
            "i=0\nwhile [ $i -lt 300 ]; do\n  echo $i > '{b}'\n  sleep 0.1\n  i=$((i+1))\ndone\n",
            b = beat.display()
        ),
    )?;
    Ok(path)
}

/// The path of `python3`.
pub(crate) fn python3() -> PathBuf {
    common::e2e::which("python3").unwrap_or_else(|| PathBuf::from("python3"))
}
