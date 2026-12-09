
use super::*;

#[test]
fn a_graft_path_is_relative_with_no_dot_component() {
    for good in ["", "a", "a/b", ".cargo/registry", "...", "a..b"] {
        assert!(valid_relative(good.as_bytes()), "{good:?}");
    }
    for bad in [
        "/", "/a", "a/", "a//b", ".", "..", "a/../b", "a/.", "./a", "a\0b",
    ] {
        assert!(!valid_relative(bad.as_bytes()), "{bad:?}");
    }
    assert!(!valid_relative(&vec![b'a'; MAX_GRAFT_PATH + 1]));
}

#[test]
fn the_access_byte_survives_a_round_trip() {
    for access in [
        GraftAccess::Read,
        GraftAccess::ReadExec,
        GraftAccess::Write,
        GraftAccess::WriteExec,
    ] {
        assert_eq!(GraftAccess::from_byte(access.byte()), Some(access));
    }
    assert_eq!(GraftAccess::from_byte(4), None);
}

// ── A graft during a run ───────────────────────────────────────────────

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Return true if this host can run a sandbox with a FUSE area.
fn ready() -> bool {
    let reason = if crate::check_availability().is_err() {
        "no Landlock or no user namespaces"
    } else if !crate::linux_fuse::tests::fuse_available() {
        "no unprivileged FUSE mount in a user namespace"
    } else if crate::find_in_path("python3", &std::env::var("PATH").unwrap_or_default()).is_none() {
        "no python3 in PATH"
    } else {
        return true;
    };
    // The pipelines set the variable: there a skip is a defect.
    assert!(
        std::env::var_os("PENT_REQUIRE_ALL_TESTS").is_none(),
        "the test does not run, and PENT_REQUIRE_ALL_TESTS is set: {reason}"
    );
    eprintln!("skip: {reason}");
    false
}

/// Wait until `path` exists.
fn wait_for(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !path.exists() {
        if std::time::Instant::now() > deadline {
            return Err(format!("{} did not appear", path.display()).into());
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    Ok(())
}

/// The process IDs (on the host) of each `sh -c` whose script contains
/// `marker`, with the parent of each one.
fn find_processes(marker: &str) -> Vec<(u32, u32)> {
    let mut found = Vec::new();
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return found;
    };
    for entry in dir.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        // The program is `sh -c SCRIPT`; another process can hold the
        // marker in a longer command line.
        let text = String::from_utf8_lossy(&cmdline);
        if !text.starts_with("sh\0-c\0") || !text.contains(marker) {
            continue;
        }
        let ppid = std::fs::read_to_string(entry.path().join("stat"))
            .ok()
            .and_then(|stat| {
                let after = stat.rsplit_once(')')?.1.to_string();
                after.split_whitespace().nth(1)?.parse::<u32>().ok()
            });
        if let Some(ppid) = ppid {
            found.push((pid, ppid));
        }
    }
    found
}

fn user_ns(pid: u32) -> std::io::Result<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/ns/user"))
}

/// The program creates a file in the root of the second area, which no
/// process has touched yet (FU-8), checks
/// that its working directory is in FUSE, reads a file through FUSE,
/// and waits for the grafts. Then it tries to remove a graft and the
/// FUSE mount, and it writes in the read-write graft, in its read-only
/// `.pent` and in the read-only graft. `umount2` gives its error number
/// through `python3`.
const SCRIPT: &str = r#"set -e
exec > "$T/out" 2>&1
: pent-graft-test-marker
: > "$B/new-in-root"
[ "$(stat -c %d .)" = "$(stat -c %d "$A")" ] && echo cwd-in-fuse
cat "$A/sub/file"
(echo x > "$A/sub/.pent/f0") 2>/dev/null && echo fuse-pent-writable || echo fuse-pent-readonly
: > "$T/ready"
i=0
while [ ! -e "$T/grafted" ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done
grep -c " $A/sub " /proc/self/mountinfo
grep -c " $A/other " /proc/self/mountinfo
python3 -I -c '
import ctypes, os
libc = ctypes.CDLL(None, use_errno=True)
for p in (os.environ["A"] + "/sub", os.environ["A"]):
    r = libc.umount2(p.encode(), 0)
    print(0 if r == 0 else ctypes.get_errno())
'
(echo x > "$A/sub/file2") 2>/dev/null && echo wrote || echo readonly
(echo x > "$A/sub/.pent/f") 2>/dev/null && echo pent-writable || echo pent-readonly
(echo x > "$A/other/file") 2>/dev/null && echo wrote || echo readonly
cat "$A/other/file"
ls /proc/self/fd | tr '\n' ' '
"#;

#[test]
fn a_graft_during_a_run_holds_and_the_program_cannot_remove_it() -> TestResult {
    if !ready() {
        return Ok(());
    }
    let tmp = tempfile::tempdir()?;
    let base = std::fs::canonicalize(tmp.path())?;
    let (ws, area, outer) = (base.join("ws"), base.join("area"), base.join("outer"));
    // The Landlock rule of the second area is on its parent. The
    // child opens each path of a rule, and an open of the area itself
    // would do the first `GETATTR` of its root (FU-8) in place of the
    // hook.
    let area2 = outer.join("area2");
    std::fs::create_dir_all(&area2)?;
    std::fs::create_dir_all(area.join("sub/.pent"))?;
    std::fs::create_dir_all(area.join("other"))?;
    std::fs::create_dir(&ws)?;
    std::fs::write(area.join("sub/file"), "real\n")?;
    std::fs::write(area.join("other/file"), "other\n")?;
    std::os::unix::fs::symlink("sub", area.join("link"))?;

    let mut env = crate::build_env(&[]);
    env.insert("T".to_string(), ws.to_string_lossy().into_owned());
    env.insert("A".to_string(), area.to_string_lossy().into_owned());
    env.insert("B".to_string(), area2.to_string_lossy().into_owned());
    // The working directory is in the area, and its `.pent` gets a
    // read-only mount in the session before FUSE covers the area.
    let mut config =
        crate::SandboxConfig::new(ws.clone(), crate::system_default_paths(), area.join("sub"))
            .with_env(env.clone())
            .with_network(crate::NetworkMode::LocalhostOnly);
    for dir in [&area, &outer] {
        config
            .paths
            .read_write
            .push(dir.to_string_lossy().into_owned());
    }
    config.file_areas = crate::FuseAreas::Listed(vec![area.clone(), area2.clone()]);
    let args = vec!["-c".to_string(), SCRIPT.to_string()];
    let path_dirs = crate::resolve_path_directories();
    let spawned = crate::linux::spawn_linux(&config, "sh", &args, &env, &path_dirs)?;
    let mut child = spawned.child;
    let files = spawned.files.ok_or("the spawn gave no FUSE areas")?;
    let result = (|| -> TestResult {
        wait_for(&ws.join("ready"))?;
        let paths: Vec<&Path> = files.areas().iter().map(|a| a.path.as_path()).collect();
        assert_eq!(paths, [area.as_path(), area2.as_path()]);

        // The program is in a user namespace of its own, below the one
        // of the session: PID 1 of the sandbox, its parent, is in the
        // namespace of the session.
        let procs = find_processes("pent-graft-test-marker");
        let [(program, init)] = procs[..] else {
            return Err(format!("not one program in /proc: {procs:?}").into());
        };
        let program_ns = user_ns(program)?;
        let own_ns = std::fs::read_link("/proc/self/ns/user")?;
        assert_ne!(program_ns, own_ns, "the program has no user namespace");
        match user_ns(init) {
            Ok(init_ns) => {
                assert_ne!(
                    program_ns, init_ns,
                    "the program is not in a nested namespace"
                );
                assert_ne!(init_ns, own_ns, "the session has no user namespace");
            }
            // Without a PID namespace (a container that keeps the masks
            // of /proc), the helper is the parent of the program, and
            // it is not dumpable.
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                assert_eq!(
                    init,
                    child.id(),
                    "the parent of the program is not the helper"
                );
            }
            Err(e) => return Err(e.into()),
        }
        // The helper is the direct child, and it is not dumpable: a
        // process of the same user cannot look into it.
        match user_ns(child.id()) {
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
            Ok(ns) => return Err(format!("the helper is dumpable: {ns:?}").into()),
        }

        // A symbolic link and a step out of the area never become a
        // graft.
        match files.graft(0, Path::new("link"), GraftAccess::Read) {
            Err(GraftError::Failed(e)) => assert_eq!(e.raw_os_error(), Some(libc::ELOOP)),
            other => return Err(format!("a graft of a link: {other:?}").into()),
        }
        assert!(matches!(
            files.graft(0, Path::new("../ws"), GraftAccess::Read),
            Err(GraftError::BadPath(_))
        ));
        assert!(matches!(
            files.graft(2, Path::new("sub"), GraftAccess::Read),
            Err(GraftError::NoArea(2))
        ));
        files.graft(0, Path::new("sub"), GraftAccess::Write)?;
        files.graft(0, Path::new("other"), GraftAccess::Read)?;
        std::fs::write(ws.join("grafted"), "")?;
        Ok(())
    })();
    if result.is_err() {
        // Unblock the program, so that the wait below ends.
        let _ = std::fs::write(ws.join("grafted"), "");
        let _ = child.kill();
    }
    let status = child.wait()?;
    result?;
    let out = std::fs::read_to_string(ws.join("out"))?;
    assert!(status.success(), "the program failed: {status}\n{out}");
    // EPERM is 1: the program has no capability over the mounts.
    assert_eq!(
            out,
            // The last line: `ls` has only the standard three and its own
            // listing, so no socket of pent reached the program.
            "cwd-in-fuse\nreal\nfuse-pent-readonly\n1\n1\n1\n1\nwrote\npent-readonly\nreadonly\nother\n0 1 2 3 "
        );
    assert!(area2.join("new-in-root").exists());
    assert_eq!(std::fs::read_to_string(area.join("sub/file2"))?, "x\n");
    // The helper ended with the session.
    assert!(matches!(
        files.graft(0, Path::new("sub"), GraftAccess::Read),
        Err(GraftError::HelperGone)
    ));
    Ok(())
}

/// The program reads two grafted directories, waits while the host
/// moves one away and replaces the other, and then waits until each
/// path shows the state of the host (at most 5 s).
const STALE_SCRIPT: &str = r#"set -e
exec > "$T/out" 2>&1
cat "$A/moved/f" "$A/swapped/f"
: > "$T/ready"
i=0
while [ ! -e "$T/grafted" ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done
grep -c " $A/moved " /proc/self/mountinfo
grep -c " $A/swapped " /proc/self/mountinfo
cat "$A/moved/f" "$A/swapped/f"
: > "$T/checked"
i=0
while [ ! -e "$T/changed" ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done
i=0
while [ -e "$A/moved" ] && [ $i -lt 100 ]; do sleep 0.05; i=$((i+1)); done
[ -e "$A/moved" ] && echo moved-stays || echo moved-gone
i=0
while [ "$(cat "$A/swapped/f")" != new ] && [ $i -lt 100 ]; do sleep 0.05; i=$((i+1)); done
cat "$A/swapped/f"
grep -c " $A/moved " /proc/self/mountinfo || true
grep -c " $A/swapped " /proc/self/mountinfo || true
"#;

/// A graft holds an inode, not a path. When the host moves the real
/// directory away or puts a new directory at its path, the graft goes
/// away, and the path shows the state of the host.
#[test]
fn a_graft_goes_away_when_the_host_moves_or_replaces_its_directory() -> TestResult {
    if !ready() {
        return Ok(());
    }
    let tmp = tempfile::tempdir()?;
    let base = std::fs::canonicalize(tmp.path())?;
    let (ws, area) = (base.join("ws"), base.join("area"));
    for dir in ["moved", "swapped"] {
        std::fs::create_dir_all(area.join(dir))?;
        std::fs::write(area.join(dir).join("f"), format!("{dir}\n"))?;
    }
    std::fs::create_dir(&ws)?;

    let mut env = crate::build_env(&[]);
    env.insert("T".to_string(), ws.to_string_lossy().into_owned());
    env.insert("A".to_string(), area.to_string_lossy().into_owned());
    let mut config =
        crate::SandboxConfig::new(ws.clone(), crate::system_default_paths(), ws.clone())
            .with_env(env.clone())
            .with_network(crate::NetworkMode::LocalhostOnly);
    config
        .paths
        .read_write
        .push(area.to_string_lossy().into_owned());
    config.file_areas = crate::FuseAreas::Listed(vec![area.clone()]);
    let args = vec!["-c".to_string(), STALE_SCRIPT.to_string()];
    let path_dirs = crate::resolve_path_directories();
    let spawned = crate::linux::spawn_linux(&config, "sh", &args, &env, &path_dirs)?;
    let mut child = spawned.child;
    let files = spawned.files.ok_or("the spawn gave no FUSE areas")?;
    let result = (|| -> TestResult {
        wait_for(&ws.join("ready"))?;
        files.graft(0, Path::new("moved"), GraftAccess::Read)?;
        files.graft(0, Path::new("swapped"), GraftAccess::Read)?;
        std::fs::write(ws.join("grafted"), "")?;
        wait_for(&ws.join("checked"))?;
        std::fs::rename(area.join("moved"), base.join("moved-away"))?;
        std::fs::rename(area.join("swapped"), area.join("swapped.old"))?;
        std::fs::create_dir(area.join("swapped"))?;
        std::fs::write(area.join("swapped/f"), "new\n")?;
        std::fs::write(ws.join("changed"), "")?;
        Ok(())
    })();
    if result.is_err() {
        // Unblock the program, so that the waits below end.
        let _ = std::fs::write(ws.join("grafted"), "");
        let _ = std::fs::write(ws.join("changed"), "");
        let _ = child.kill();
    }
    let status = child.wait()?;
    result?;
    let out = std::fs::read_to_string(ws.join("out"))?;
    assert!(status.success(), "the program failed: {status}\n{out}");
    assert_eq!(
        out,
        "moved\nswapped\n1\n1\nmoved\nswapped\nmoved-gone\nnew\n0\n0\n"
    );
    Ok(())
}

/// The program in the home area. Each line names the result of one
/// access; see the expected text in the test.
const HOME_SCRIPT: &str = r#"set -e
exec > "$T/out" 2>&1
: pent-home-area-test-marker
cat "$H/open.txt"
(cat "$H/secret.txt") 2>/dev/null || echo read-refused
[ -e "$H/secret.txt" ] && echo see-free
("$H/bin/run.sh") 2>/dev/null || echo exec-refused
"$H/xbin/run.sh"
(echo x > "$H/new.txt") 2>/dev/null || echo create-refused
echo a > "$H/w/tmp"
mv "$H/w/tmp" "$H/w/target"
mkdir "$H/w/d"
mv "$H/w/target" "$H/w/d/t"
cat "$H/w/d/t"
echo new > "$H/w/next"
mv "$H/w/next" "$H/cfg"
echo again >> "$H/cfg"
mkdir "$H/made"
echo m > "$H/made/f"
ln -s d/t "$H/w/link"
readlink "$H/w/link"
mkfifo "$H/w/fifo"
[ -p "$H/w/fifo" ] && echo fifo
(mv "$H/w/d/t" "$H/stolen") 2>/dev/null || echo move-out-refused
(mv "$H/open.txt" "$H/w/taken") 2>/dev/null || echo remove-refused
: > "$T/ready"
i=0
while [ ! -e "$T/grafted" ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done
cat "$H/graft/file"
"#;

/// A home directory below `/tmp`: the home is its own area, which the
/// child binds back, and the rules on `/tmp` do not reach into it.
#[test]
fn the_home_area_applies_the_grants_and_its_rule_covers_a_graft() -> TestResult {
    if !ready() {
        return Ok(());
    }
    let tmp = tempfile::tempdir()?;
    home_area_run(&std::fs::canonicalize(tmp.path())?)
}

/// A home directory next to the test binary, below `/home` on each
/// machine of the tests: the home is inside an area of the host, and
/// only the rule on that FUSE root gives Landlock rights there.
#[test]
fn an_area_of_the_host_applies_the_grants_and_its_rule_covers_a_graft() -> TestResult {
    if !ready() {
        return Ok(());
    }
    let exe = std::env::current_exe()?;
    let dir = exe.parent().ok_or("the test binary has no directory")?;
    let tmp = tempfile::tempdir_in(dir)?;
    let base = std::fs::canonicalize(tmp.path())?;
    let areas = crate::linux::default_fuse_areas(None);
    if !areas.iter().any(|a| base.starts_with(a)) {
        let reason = "the directory of the test binary is in no area of the host";
        assert!(
            std::env::var_os("PENT_REQUIRE_ALL_TESTS").is_none(),
            "the test does not run, and PENT_REQUIRE_ALL_TESTS is set: {reason}"
        );
        eprintln!("skip: {reason}");
        return Ok(());
    }
    home_area_run(&base)
}

/// Run [`HOME_SCRIPT`] with a home directory below `base`.
fn home_area_run(base: &Path) -> TestResult {
    let (ws, home) = (base.join("ws"), base.join("home"));
    for dir in ["bin", "xbin", "w", "graft"] {
        std::fs::create_dir_all(home.join(dir))?;
    }
    std::fs::create_dir(&ws)?;
    std::fs::write(home.join("open.txt"), "open\n")?;
    std::fs::write(home.join("secret.txt"), "SECRET\n")?;
    std::fs::write(home.join("cfg"), "old\n")?;
    std::fs::write(home.join("graft/file"), "grafted\n")?;
    for dir in ["bin", "xbin"] {
        let script = home.join(dir).join("run.sh");
        std::fs::write(&script, format!("#!/bin/sh\necho ran-{dir}\n"))?;
        std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
    }

    let text = |p: &Path| p.to_string_lossy().into_owned();
    let mut env = crate::build_env(&[]);
    env.insert("T".to_string(), text(&ws));
    env.insert("H".to_string(), text(&home));
    env.insert("HOME".to_string(), text(&home));
    let mut config =
        crate::SandboxConfig::new(ws.clone(), crate::system_default_paths(), ws.clone())
            .with_env(env.clone())
            .with_network(crate::NetworkMode::LocalhostOnly);
    config.file_areas = crate::FuseAreas::OutsideBase;
    config.paths.read.push(text(&home.join("open.txt")));
    config.paths.read.push(text(&home.join("bin")));
    // A script needs a read by its interpreter too; an execute-only
    // grant is for a binary.
    config.paths.execute.push(text(&home.join("xbin")));
    config.paths.read.push(text(&home.join("xbin")));
    // A directory, a file and a directory that does not exist yet.
    for p in ["w", "cfg", "made"] {
        config.paths.read_write.push(text(&home.join(p)));
    }
    let args = vec!["-c".to_string(), HOME_SCRIPT.to_string()];
    let path_dirs = crate::resolve_path_directories();
    let spawned = crate::linux::spawn_linux(&config, "sh", &args, &env, &path_dirs)?;
    let mut child = spawned.child;
    let files = spawned.files.ok_or("the spawn gave no FUSE areas")?;
    let result = (|| -> TestResult {
        wait_for(&ws.join("ready"))?;
        let index = files
            .areas()
            .iter()
            .position(|a| home.starts_with(&a.path))
            .ok_or("no area holds the home directory")?;
        let area = files.areas().get(index).ok_or("no area")?;
        let graft = home.strip_prefix(&area.path)?.join("graft");
        // Only the rule on the FUSE root covers this graft: no grant
        // names it.
        files.graft(index, &graft, GraftAccess::Read)?;
        std::fs::write(ws.join("grafted"), "")?;
        Ok(())
    })();
    if result.is_err() {
        // Unblock the program, so that the wait below ends. A failure means
        // that the program ended already.
        let _ = std::fs::write(ws.join("grafted"), "");
        let _ = child.kill();
    }
    let status = child.wait()?;
    let out = std::fs::read_to_string(ws.join("out")).unwrap_or_default();
    if let Err(e) = result {
        return Err(format!("{e}; the program wrote:\n{out}").into());
    }
    assert!(status.success(), "the program failed: {status}\n{out}");
    assert_eq!(
        out,
        "open\nread-refused\nsee-free\nexec-refused\nran-xbin\n\
             create-refused\na\nd/t\nfifo\nmove-out-refused\nremove-refused\ngrafted\n"
    );
    // The renames went to the real tree, and the file rule still holds
    // after the rename put a new inode at its path.
    assert_eq!(std::fs::read_to_string(home.join("cfg"))?, "new\nagain\n");
    assert_eq!(std::fs::read_to_string(home.join("made/f"))?, "m\n");
    assert!(home.join("w/d/t").exists());
    assert!(!home.join("new.txt").exists() && !home.join("stolen").exists());
    Ok(())
}

/// The chain of the processes of a caller and its working directory.
type FactsOf = (Vec<pent_rules::ProcessFacts>, Option<String>);

/// A decider for the tests: it allows the listed requests, refuses the
/// rest, hides the paths below `pent`, and records each question.
#[derive(Debug)]
struct FakeDecider {
    allow: Vec<pent_rules::Request>,
    pent: PathBuf,
    asked: std::sync::Mutex<Vec<(String, pent_rules::Request)>>,
    /// The facts of the caller of each question: the chain of its
    /// processes and its working directory.
    facts: std::sync::Mutex<Vec<(pent_rules::Request, FactsOf)>>,
    /// The widths that a graft may give.
    graftable: Vec<PathBuf>,
    /// The target of an allowed request, for the graft of an answer.
    targets: Vec<(pent_rules::Request, pent_rules::Target)>,
    /// How long `graft_plan` waits: a slow decider shows that the
    /// program waits for the grafts at the start.
    graft_delay: std::time::Duration,
    /// The holes of each graft: the paths below a graftable width.
    holes: Vec<PathBuf>,
    /// The requests that a rule allows: the decider knows them with no
    /// question, as the chain of `pent run` knows a rule.
    rules: Vec<pent_rules::Request>,
}

impl FakeDecider {
    fn new(allow: Vec<pent_rules::Request>, pent: PathBuf) -> Self {
        Self {
            allow,
            pent,
            asked: std::sync::Mutex::new(Vec::new()),
            facts: std::sync::Mutex::new(Vec::new()),
            graftable: Vec::new(),
            targets: Vec::new(),
            graft_delay: std::time::Duration::ZERO,
            holes: Vec::new(),
            rules: Vec::new(),
        }
    }
}

impl crate::AccessDecider for FakeDecider {
    fn known(&self, request: &pent_rules::Request) -> Option<pent_rules::Decision> {
        self.rules
            .contains(request)
            .then_some(pent_rules::Decision::Allow)
    }

    fn decide(
        &self,
        caller: &crate::Caller,
        request: pent_rules::Request,
        _deadline: std::time::Duration,
    ) -> pent_rules::Decision {
        let decision = if self.allow.contains(&request) {
            pent_rules::Decision::Allow
        } else {
            pent_rules::Decision::Deny
        };
        self.facts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((request.clone(), caller.facts()));
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((caller.name().to_string(), request));
        decision
    }

    fn hidden(&self, path: &Path) -> bool {
        path.starts_with(&self.pent)
    }

    fn normal_write(&self, path: &Path) -> bool {
        !path.starts_with(&self.pent)
    }

    fn moves_guard(&self, _from: &Path, _to: &Path) -> bool {
        false
    }

    fn graft_plan(&self, target: &pent_rules::Target) -> Option<Vec<PathBuf>> {
        std::thread::sleep(self.graft_delay);
        let pent_rules::Target::File {
            width: pent_rules::PathWidth::Subtree(base),
            ..
        } = target
        else {
            return None;
        };
        let base = base.as_path();
        self.graftable.iter().any(|g| g == base).then(|| {
            self.holes
                .iter()
                .filter(|h| h.starts_with(base))
                .cloned()
                .collect()
        })
    }

    fn decide_target(
        &self,
        caller: &crate::Caller,
        request: pent_rules::Request,
        deadline: std::time::Duration,
    ) -> (pent_rules::Decision, Option<pent_rules::Target>) {
        let target = self
            .targets
            .iter()
            .find(|(r, _)| *r == request)
            .map(|(_, t)| t.clone());
        (self.decide(caller, request, deadline), target)
    }
}

/// The program of the test of the kinds and the classes. Each line
/// names the result of one access.
const KINDS_SCRIPT: &str = r#"set -e
exec > "$T/out" 2>&1
: pent-kinds-test-marker
[ -e "$H/notes.txt" ] && echo see
ls "$H/docs" > /dev/null && echo listed
(ls "$H/private") 2>/dev/null || echo list-refused
cat "$H/notes.txt"
(cat "$H/other.txt") 2>/dev/null || echo read-refused
(cat "$H/notes.txt.secret") 2>/dev/null || echo old-sibling-refused
(echo w > "$H/docs/new.txt") && echo wrote
(echo x > "$H/unrelated") 2>/dev/null || echo create-refused
(mkdir "$H/docs/dir") 2>/dev/null || echo mkdir-refused
(rm "$H/docs/keep") 2>/dev/null || echo delete-refused
"$H/bin/tool.sh"
[ -e "$H/.config/pent" ] || echo pent-hidden
(cat "$H/.config/pent/rules.toml") 2>&1 | grep -q "No such file" && echo pent-enoent
ls -a "$H/.config" | grep -c pent || true
echo new > "$H/.claude.json.tmp.1"
mv "$H/.claude.json.tmp.1" "$H/.claude.json"
cat "$H/.claude.json"
(rm "$H/.claude.json.bak") 2>/dev/null || echo old-sibling-kept
"#;

/// Each row of the tables of sections 5.2 and 5.3 of the design that
/// the FUSE server decides: "see" is free, list, read, write and exec
/// ask, a refusal gives `EACCES`, the files of pent give `ENOENT` and
/// are not in a listing, and an atomic write of one file in a
/// directory with no rule works through its temporary sibling.
#[test]
fn each_kind_asks_and_the_files_of_pent_are_hidden() -> TestResult {
    if !ready() {
        return Ok(());
    }
    let tmp = tempfile::tempdir()?;
    let base = std::fs::canonicalize(tmp.path())?;
    let (ws, home) = (base.join("ws"), base.join("home"));
    for dir in ["docs", "private", "bin", ".config/pent", ".config/app"] {
        std::fs::create_dir_all(home.join(dir))?;
    }
    std::fs::create_dir(&ws)?;
    for (file, text) in [
        ("notes.txt", "notes\n"),
        ("notes.txt.secret", "SECRET\n"),
        ("other.txt", "other\n"),
        ("docs/keep", "keep\n"),
        (".config/pent/rules.toml", "RULES\n"),
        (".claude.json", "old\n"),
        (".claude.json.bak", "backup\n"),
    ] {
        std::fs::write(home.join(file), text)?;
    }
    let tool = home.join("bin/tool.sh");
    std::fs::write(&tool, "#!/bin/sh\necho ran-tool\n")?;
    std::fs::set_permissions(&tool, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;

    let text = |p: &Path| p.to_string_lossy().into_owned();
    let file = |kind, p: &Path| -> Result<pent_rules::Request, Box<dyn std::error::Error>> {
        Ok(pent_rules::Request::File {
            kind,
            path: pent_rules::RulePath::new(p.to_path_buf())?,
        })
    };
    use pent_rules::FileKind::{Exec, List, Read, Write};
    let decider = Arc::new(FakeDecider::new(
        vec![
            file(List, &home.join("docs"))?,
            file(List, &home.join(".config"))?,
            file(Read, &home.join("notes.txt"))?,
            file(Write, &home.join("docs/new.txt"))?,
            file(Read, &tool)?,
            file(Exec, &tool)?,
        ],
        home.join(".config/pent"),
    ));
    let mut env = crate::build_env(&[]);
    env.insert("T".to_string(), text(&ws));
    env.insert("H".to_string(), text(&home));
    env.insert("HOME".to_string(), text(&home));
    let mut config =
        crate::SandboxConfig::new(ws.clone(), crate::system_default_paths(), ws.clone())
            .with_env(env.clone())
            .with_network(crate::NetworkMode::LocalhostOnly);
    config.file_areas = crate::FuseAreas::OutsideBase;
    // The only grant in the home: one file, in a directory with no
    // rule, so its atomic write goes through a temporary sibling.
    config
        .paths
        .read_write
        .push(text(&home.join(".claude.json")));
    config.file_decider = Some(decider.clone());
    let args = vec!["-c".to_string(), KINDS_SCRIPT.to_string()];
    let spawned = crate::linux::spawn_linux(
        &config,
        "sh",
        &args,
        &env,
        &crate::resolve_path_directories(),
    )?;
    let mut child = spawned.child;
    let events = spawned.events.ok_or("the run has no event channel")?;
    // The test grafts nothing itself.
    drop(spawned.files);
    let status = child.wait()?;
    let out = std::fs::read_to_string(ws.join("out")).unwrap_or_default();
    assert!(status.success(), "the program failed: {status}\n{out}");
    // Each decision of the decider is an event of the run.
    let mut seen = Vec::new();
    while let Ok(event) = events.recv_timeout(std::time::Duration::from_secs(5)) {
        seen.push(event);
    }
    assert!(
        seen.iter().any(|e| matches!(e, pent_rules::WatchEvent::Fs {
                op: pent_rules::FsOp::List,
                path,
                outcome: pent_rules::Outcome::Denied,
                ..
            } if *path == home.join("private"))),
        "{seen:?}"
    );
    assert_eq!(
        out,
        "see\nlisted\nlist-refused\nnotes\nread-refused\nold-sibling-refused\nwrote\n\
             create-refused\nmkdir-refused\ndelete-refused\nran-tool\npent-hidden\n\
             pent-enoent\n0\nnew\nold-sibling-kept\n"
    );
    assert_eq!(std::fs::read_to_string(home.join(".claude.json"))?, "new\n");
    assert!(!home.join("unrelated").exists() && home.join("docs/keep").exists());
    assert!(home.join(".claude.json.bak").exists());

    let asked = decider
        .asked
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let requests: Vec<&pent_rules::Request> = asked.iter().map(|(_, r)| r).collect();
    let asks_for = |p: PathBuf| {
        requests
            .iter()
            .filter(|r| matches!(r, pent_rules::Request::File { path, .. } if path.as_path() == p))
            .count()
    };
    // The files of pent ask nothing, and neither does the grant and
    // its temporary sibling.
    for p in [
        ".config/pent",
        ".config/pent/rules.toml",
        ".claude.json",
        ".claude.json.tmp.1",
    ] {
        assert_eq!(asks_for(home.join(p)), 0, "{p} asked: {requests:?}");
    }
    // "See" asks nothing: only the read of `notes.txt` asks.
    assert_eq!(asks_for(home.join("notes.txt")), 1, "{requests:?}");
    // An old file with a name like a sibling asks as itself.
    assert!(requests.contains(&&file(Read, &home.join("notes.txt.secret"))?));
    assert!(requests.contains(&&file(List, &home.join("private"))?));
    assert!(requests.contains(&&file(Write, &home.join("unrelated"))?));
    // The question names the program that made the access.
    let other = ("cat".to_string(), file(Read, &home.join("other.txt"))?);
    assert!(asked.contains(&other), "{asked:?}");
    // The question has the facts of the program: its command line, the
    // shell of the script above it, and its working directory. The
    // chain stops before the processes of pent.
    let facts = decider
        .facts
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let (chain, cwd) = facts
        .iter()
        .find(|(r, _)| *r == other.1)
        .map(|(_, f)| f.clone())
        .ok_or("no facts for the read of other.txt")?;
    let names: Vec<&str> = chain.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names.first(), Some(&"cat"), "{chain:?}");
    assert_eq!(names.last(), Some(&"sh"), "{chain:?}");
    assert!(names.iter().all(|n| *n == "cat" || *n == "sh"), "{chain:?}");
    assert_eq!(
        chain.first().map(|p| p.command.clone()),
        Some(vec!["cat".to_string(), text(&home.join("other.txt"))]),
    );
    let script = chain.last().map(|p| p.command.clone()).unwrap_or_default();
    assert_eq!(
        script.get(..2),
        Some(&["sh".to_string(), "-c".to_string()][..])
    );
    assert_eq!(cwd.as_deref(), Some(text(&ws).as_str()));
    Ok(())
}

/// The program of the test of the grafts. It reads the mounts first,
/// before any access to the home directory.
const GRAFT_SCRIPT: &str = r#"set -e
exec > "$T/out" 2>&1
: pent-graft-start-marker
for d in proj ws2 nograft xonly ans keep; do
  grep -q " $H/$d " /proc/self/mountinfo && echo "graft-$d" || true
done
cat "$H/proj/f"
(echo x > "$H/proj/f") 2>/dev/null || echo proj-readonly
("$H/proj/run.sh") 2>/dev/null || echo proj-noexec
echo w > "$H/ws2/new"
cat "$H/ans/one"
i=0
while ! grep -q " $H/ans " /proc/self/mountinfo && [ $i -lt 100 ]; do sleep 0.02; i=$((i+1)); done
grep -q " $H/ans " /proc/self/mountinfo && echo graft-ans-later
cat "$H/ans/two"
cat "$H/keep/one"
cat "$H/keep/two"
"#;

/// The grants at the start and the width of an answer become grafts,
/// with the right attributes; the decider can keep a width with FUSE.
#[test]
fn the_grants_and_an_answer_become_grafts() -> TestResult {
    if !ready() {
        return Ok(());
    }
    let tmp = tempfile::tempdir()?;
    let base = std::fs::canonicalize(tmp.path())?;
    let (ws, home) = (base.join("ws"), base.join("home"));
    for dir in ["proj", "ws2", "nograft", "xonly", "ans", "keep"] {
        std::fs::create_dir_all(home.join(dir))?;
    }
    std::fs::create_dir(&ws)?;
    for (file, text) in [
        ("proj/f", "proj\n"),
        ("ans/one", "one\n"),
        ("ans/two", "two\n"),
        ("keep/one", "kept1\n"),
        ("keep/two", "kept2\n"),
    ] {
        std::fs::write(home.join(file), text)?;
    }
    let script = home.join("proj/run.sh");
    std::fs::write(&script, "#!/bin/sh\necho ran\n")?;
    std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;

    let text = |p: &Path| p.to_string_lossy().into_owned();
    let rule_path = |p: &Path| pent_rules::RulePath::new(p.to_path_buf());
    let file = |kind, p: &Path| -> Result<pent_rules::Request, Box<dyn std::error::Error>> {
        Ok(pent_rules::Request::File {
            kind,
            path: rule_path(p)?,
        })
    };
    let subtree = |kind, p: &Path| -> Result<pent_rules::Target, Box<dyn std::error::Error>> {
        Ok(pent_rules::Target::File {
            kind,
            width: pent_rules::PathWidth::Subtree(rule_path(p)?),
        })
    };
    use pent_rules::FileKind::Read;
    let mut fake = FakeDecider::new(
        vec![
            file(Read, &home.join("ans/one"))?,
            file(Read, &home.join("keep/one"))?,
            file(Read, &home.join("keep/two"))?,
        ],
        home.join(".config/pent"),
    );
    // `nograft` and `keep` hold, say, a credential: no graft.
    fake.graftable = ["proj", "ws2", "xonly", "ans"]
        .iter()
        .map(|d| home.join(d))
        .collect();
    fake.graft_delay = std::time::Duration::from_millis(300);
    fake.targets = vec![
        (
            file(Read, &home.join("ans/one"))?,
            subtree(Read, &home.join("ans"))?,
        ),
        (
            file(Read, &home.join("keep/one"))?,
            subtree(Read, &home.join("keep"))?,
        ),
    ];
    let decider = Arc::new(fake);
    let mut env = crate::build_env(&[]);
    env.insert("T".to_string(), text(&ws));
    env.insert("H".to_string(), text(&home));
    env.insert("HOME".to_string(), text(&home));
    let mut config =
        crate::SandboxConfig::new(ws.clone(), crate::system_default_paths(), ws.clone())
            .with_env(env.clone())
            .with_network(crate::NetworkMode::LocalhostOnly);
    config.file_areas = crate::FuseAreas::OutsideBase;
    config.paths.read.push(text(&home.join("proj")));
    config.paths.read.push(text(&home.join("nograft")));
    config.paths.read_write.push(text(&home.join("ws2")));
    // An execute-only grant gives no read, and a graft would.
    config.paths.execute.push(text(&home.join("xonly")));
    config.file_decider = Some(decider.clone());
    let args = vec!["-c".to_string(), GRAFT_SCRIPT.to_string()];
    let spawned = crate::linux::spawn_linux(
        &config,
        "sh",
        &args,
        &env,
        &crate::resolve_path_directories(),
    )?;
    let mut child = spawned.child;
    drop(spawned.files);
    let status = child.wait()?;
    let out = std::fs::read_to_string(ws.join("out")).unwrap_or_default();
    assert!(status.success(), "the program failed: {status}\n{out}");
    assert_eq!(
        out,
        "graft-proj\ngraft-ws2\nproj\nproj-readonly\nproj-noexec\none\ngraft-ans-later\ntwo\n\
             kept1\nkept2\n"
    );
    assert_eq!(std::fs::read_to_string(home.join("ws2/new"))?, "w\n");
    let asked = decider
        .asked
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let asked_for = |p: &str| -> Result<bool, Box<dyn std::error::Error>> {
        let wanted = file(Read, &home.join(p))?;
        Ok(asked.iter().any(|(_, r)| *r == wanted))
    };
    // The graft of the answer serves `ans/two` with no question; the
    // width that the decider keeps with FUSE asks for each file.
    assert!(asked_for("ans/one")? && !asked_for("ans/two")?, "{asked:?}");
    assert!(
        asked_for("keep/one")? && asked_for("keep/two")?,
        "{asked:?}"
    );
    // The grants at the start ask nothing.
    assert!(!asked_for("proj/f")?, "{asked:?}");
    Ok(())
}

/// The program of the test of the holes.
const HOLES_SCRIPT: &str = r#"set -e
exec > "$T/out" 2>&1
: pent-graft-holes-marker
cat "$H/cfg/open.txt"
i=0
while ! grep -q " $H/cfg " /proc/self/mountinfo && [ $i -lt 100 ]; do sleep 0.02; i=$((i+1)); done
for d in cfg cfg/secret cfg/key.txt; do
  grep -q " $H/$d " /proc/self/mountinfo && echo "mount-$d" || true
done
cat "$H/cfg/open2.txt"
(cat "$H/cfg/secret/x") 2>/dev/null || echo secret-refused
(cat "$H/cfg/key.txt") 2>/dev/null || echo key-refused
(echo n > "$H/cfg/secret/new") 2>/dev/null || echo secret-create-refused
"#;

/// A rule on a width with a sensitive directory and a sensitive file
/// inside it becomes a graft with two holes at its first access: the
/// rest is native, and each access in a hole still asks. The CLI holds
/// such a rule back from the static grants, so the test gives it as the
/// decider would: an allow with the target of the rule.
#[test]
fn a_graft_keeps_its_holes_with_fuse() -> TestResult {
    if !ready() {
        return Ok(());
    }
    let tmp = tempfile::tempdir()?;
    let base = std::fs::canonicalize(tmp.path())?;
    let (ws, home) = (base.join("ws"), base.join("home"));
    std::fs::create_dir_all(home.join("cfg/secret"))?;
    std::fs::create_dir(&ws)?;
    std::fs::write(home.join("cfg/open.txt"), "open\n")?;
    std::fs::write(home.join("cfg/open2.txt"), "open2\n")?;
    std::fs::write(home.join("cfg/secret/x"), "SECRET\n")?;
    std::fs::write(home.join("cfg/key.txt"), "KEY\n")?;

    let text = |p: &Path| p.to_string_lossy().into_owned();
    let open = pent_rules::Request::File {
        kind: pent_rules::FileKind::Read,
        path: pent_rules::RulePath::new(home.join("cfg/open.txt"))?,
    };
    let rule = pent_rules::Target::File {
        kind: pent_rules::FileKind::Read,
        width: pent_rules::PathWidth::Subtree(pent_rules::RulePath::new(home.join("cfg"))?),
    };
    let mut fake = FakeDecider::new(vec![open.clone()], home.join(".config/pent"));
    fake.rules = vec![open.clone()];
    fake.targets = vec![(open, rule)];
    fake.graftable = vec![home.join("cfg")];
    fake.holes = vec![home.join("cfg/secret"), home.join("cfg/key.txt")];
    let decider = Arc::new(fake);
    let mut env = crate::build_env(&[]);
    env.insert("T".to_string(), text(&ws));
    env.insert("H".to_string(), text(&home));
    env.insert("HOME".to_string(), text(&home));
    let mut config =
        crate::SandboxConfig::new(ws.clone(), crate::system_default_paths(), ws.clone())
            .with_env(env.clone())
            .with_network(crate::NetworkMode::LocalhostOnly);
    config.file_areas = crate::FuseAreas::OutsideBase;
    config.file_decider = Some(decider.clone());
    let args = vec!["-c".to_string(), HOLES_SCRIPT.to_string()];
    let spawned = crate::linux::spawn_linux(
        &config,
        "sh",
        &args,
        &env,
        &crate::resolve_path_directories(),
    )?;
    let mut child = spawned.child;
    drop(spawned.files);
    let status = child.wait()?;
    let out = std::fs::read_to_string(ws.join("out")).unwrap_or_default();
    assert!(status.success(), "the program failed: {status}\n{out}");
    assert_eq!(
        out,
        "open\nmount-cfg\nmount-cfg/secret\nmount-cfg/key.txt\nopen2\nsecret-refused\n\
             key-refused\nsecret-create-refused\n"
    );
    let asked = decider
        .asked
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let asked_for = |p: &str| {
        asked.iter().any(|(_, r)| {
            matches!(r, pent_rules::Request::File { path, .. }
                    if path.as_path() == home.join(p))
        })
    };
    // The graft serves the rest with no question; the holes ask.
    assert!(
        asked_for("cfg/open.txt") && !asked_for("cfg/open2.txt"),
        "{asked:?}"
    );
    assert!(
        asked_for("cfg/secret/x") && asked_for("cfg/key.txt"),
        "{asked:?}"
    );
    assert!(asked_for("cfg/secret/new"), "{asked:?}");
    Ok(())
}

/// The program of the test of the child grafts. It reads the mounts
/// first, before any access to the home directory.
const CHILDREN_SCRIPT: &str = r#"set -e
exec > "$T/out" 2>&1
for d in cfg cfg/git cfg/gh cfg/pent; do
  grep -q " $H/$d " /proc/self/mountinfo && echo "graft-$d" || true
done
cat "$H/cfg/git/config"
[ -e "$H/cfg/pent" ] || echo pent-hidden
(echo x > "$H/cfg/new") 2>/dev/null || echo create-refused
cat "$H/ans/top.txt"
i=0
while ! grep -q " $H/ans/a " /proc/self/mountinfo && [ $i -lt 100 ]; do sleep 0.02; i=$((i+1)); done
for d in ans ans/a ans/b; do
  grep -q " $H/$d " /proc/self/mountinfo && echo "graft-$d" || true
done
cat "$H/ans/a/f"
(cat "$H/ans/b/f") 2>/dev/null || echo b-refused
"#;

/// A width that cannot be one graft, from a grant at the start or from
/// an answer, grafts each child that is safe alone. The width itself
/// stays with FUSE: a new name in it still goes to the decider, and a
/// file of pent in it stays hidden.
#[test]
fn a_width_that_cannot_be_one_graft_grafts_its_safe_children() -> TestResult {
    if !ready() {
        return Ok(());
    }
    let tmp = tempfile::tempdir()?;
    let base = std::fs::canonicalize(tmp.path())?;
    let (ws, home) = (base.join("ws"), base.join("home"));
    for dir in ["cfg/git", "cfg/gh", "cfg/pent", "ans/a", "ans/b"] {
        std::fs::create_dir_all(home.join(dir))?;
    }
    std::fs::create_dir(&ws)?;
    for (file, text) in [
        ("cfg/git/config", "git\n"),
        ("cfg/gh/hosts.yml", "TOKEN\n"),
        ("cfg/pent/x", "PENT\n"),
        ("ans/top.txt", "top\n"),
        ("ans/a/f", "a\n"),
        ("ans/b/f", "b\n"),
    ] {
        std::fs::write(home.join(file), text)?;
    }

    let text = |p: &Path| p.to_string_lossy().into_owned();
    let top = pent_rules::Request::File {
        kind: pent_rules::FileKind::Read,
        path: pent_rules::RulePath::new(home.join("ans/top.txt"))?,
    };
    let answer = pent_rules::Target::File {
        kind: pent_rules::FileKind::Read,
        width: pent_rules::PathWidth::Subtree(pent_rules::RulePath::new(home.join("ans"))?),
    };
    let mut fake = FakeDecider::new(vec![top.clone()], home.join("cfg/pent"));
    fake.targets = vec![(top, answer)];
    // `cfg` and `ans` are not safe as one graft; `cfg/gh` holds a
    // credential, and `ans/b` holds a deny rule, say.
    fake.graftable = vec![home.join("cfg/git"), home.join("ans/a")];
    let decider = Arc::new(fake);
    let mut env = crate::build_env(&[]);
    env.insert("T".to_string(), text(&ws));
    env.insert("H".to_string(), text(&home));
    env.insert("HOME".to_string(), text(&home));
    let mut config =
        crate::SandboxConfig::new(ws.clone(), crate::system_default_paths(), ws.clone())
            .with_env(env.clone())
            .with_network(crate::NetworkMode::LocalhostOnly);
    config.file_areas = crate::FuseAreas::OutsideBase;
    config.paths.read.push(text(&home.join("cfg")));
    config.file_decider = Some(decider.clone());
    let args = vec!["-c".to_string(), CHILDREN_SCRIPT.to_string()];
    let spawned = crate::linux::spawn_linux(
        &config,
        "sh",
        &args,
        &env,
        &crate::resolve_path_directories(),
    )?;
    let mut child = spawned.child;
    drop(spawned.files);
    let status = child.wait()?;
    let out = std::fs::read_to_string(ws.join("out")).unwrap_or_default();
    assert!(status.success(), "the program failed: {status}\n{out}");
    // `ans/a/f` has no allow: only the graft can give it.
    assert_eq!(
        out,
        "graft-cfg/git\ngit\npent-hidden\ncreate-refused\ntop\ngraft-ans/a\na\nb-refused\n"
    );
    assert!(!home.join("cfg/new").exists());
    let asked = decider
        .asked
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let asked_for = |p: &str| {
        asked.iter().any(|(_, r)| {
            matches!(r, pent_rules::Request::File { path, .. }
                    if path.as_path() == home.join(p))
        })
    };
    assert!(asked_for("cfg/new") && asked_for("ans/b/f"), "{asked:?}");
    assert!(!asked_for("ans/a/f"), "{asked:?}");
    Ok(())
}

/// The child grafts of a width: only the safe child directories, never
/// a link, in the order of the names, and at most `MAX_CHILD_GRAFTS`.
/// A width that is safe as a whole is one graft.
#[test]
fn the_child_plans_skip_links_and_stop_at_the_limit() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let base = std::fs::canonicalize(tmp.path())?;
    let mut fake = FakeDecider::new(Vec::new(), base.join("pent"));
    let count = MAX_CHILD_GRAFTS + 6;
    for i in 0..count {
        let dir = base.join(format!("d{i:03}"));
        std::fs::create_dir(&dir)?;
        fake.graftable.push(dir);
    }
    std::fs::create_dir(base.join("unsafe"))?;
    std::fs::write(base.join("file"), "")?;
    std::os::unix::fs::symlink(base.join("d000"), base.join("a-link"))?;
    fake.graftable.push(base.join("a-link"));
    fake.graftable.push(base.join("file"));
    fake.holes = vec![base.join("d001/secret")];
    let plans = graft_plans(&fake, pent_rules::FileKind::Read, &base);
    let dirs: Vec<PathBuf> = plans.iter().map(|(d, _)| d.clone()).collect();
    let wanted: Vec<PathBuf> = (0..MAX_CHILD_GRAFTS)
        .map(|i| base.join(format!("d{i:03}")))
        .collect();
    assert_eq!(dirs, wanted);
    assert_eq!(
        plans.get(1).map(|(_, h)| h.clone()),
        Some(vec![PathBuf::from("secret")])
    );
    // A child after the first `MAX_CHILD_PLANS` gets no plan.
    let late = tempfile::tempdir()?;
    let late = std::fs::canonicalize(late.path())?;
    let mut few = FakeDecider::new(Vec::new(), late.join("pent"));
    for i in 0..MAX_CHILD_PLANS {
        std::fs::create_dir(late.join(format!("a{i:03}")))?;
    }
    std::fs::create_dir(late.join("z"))?;
    few.graftable.push(late.join("z"));
    assert!(graft_plans(&few, pent_rules::FileKind::Read, &late).is_empty());
    fake.graftable.push(base.clone());
    let whole = graft_plans(&fake, pent_rules::FileKind::Read, &base);
    assert_eq!(
        whole,
        vec![(base.clone(), vec![PathBuf::from("d001/secret")])]
    );
    Ok(())
}

/// The program of the test of a deep hole in a write graft.
const DEEP_HOLE_SCRIPT: &str = r#"set -e
exec > "$T/out" 2>&1
for d in w w/a w/a/b; do
  grep -q " $H/$d " /proc/self/mountinfo && echo "mount-$d" || true
done
(mv "$H/w/a" "$H/w/a2") 2>/dev/null && echo moved || echo move-refused
echo n > "$H/w/new"
cat "$H/w/new"
"#;

/// A write graft with a hole two levels deep: the hole goes up to the
/// child directly in the width, so the program cannot rename the parent
/// of the hole and make the sensitive path again in the real tree.
#[test]
fn a_write_graft_keeps_each_hole_directly_in_the_width() -> TestResult {
    if !ready() {
        return Ok(());
    }
    let tmp = tempfile::tempdir()?;
    let base = std::fs::canonicalize(tmp.path())?;
    let (ws, home) = (base.join("ws"), base.join("home"));
    std::fs::create_dir_all(home.join("w/a/b"))?;
    std::fs::create_dir(&ws)?;
    std::fs::write(home.join("w/a/b/x"), "SECRET\n")?;

    let text = |p: &Path| p.to_string_lossy().into_owned();
    let mut fake = FakeDecider::new(Vec::new(), home.join(".config/pent"));
    fake.graftable = vec![home.join("w")];
    fake.holes = vec![home.join("w/a/b")];
    let decider = Arc::new(fake);
    let mut env = crate::build_env(&[]);
    env.insert("T".to_string(), text(&ws));
    env.insert("H".to_string(), text(&home));
    env.insert("HOME".to_string(), text(&home));
    let mut config =
        crate::SandboxConfig::new(ws.clone(), crate::system_default_paths(), ws.clone())
            .with_env(env.clone())
            .with_network(crate::NetworkMode::LocalhostOnly);
    config.file_areas = crate::FuseAreas::OutsideBase;
    config.paths.read_write.push(text(&home.join("w")));
    config.file_decider = Some(decider);
    let args = vec!["-c".to_string(), DEEP_HOLE_SCRIPT.to_string()];
    let spawned = crate::linux::spawn_linux(
        &config,
        "sh",
        &args,
        &env,
        &crate::resolve_path_directories(),
    )?;
    let mut child = spawned.child;
    drop(spawned.files);
    let status = child.wait()?;
    let out = std::fs::read_to_string(ws.join("out")).unwrap_or_default();
    assert!(status.success(), "the program failed: {status}\n{out}");
    assert_eq!(out, "mount-w\nmount-w/a\nmove-refused\nn\n");
    assert!(home.join("w/a/b/x").exists() && !home.join("w/a2").exists());
    Ok(())
}

#[test]
fn the_holes_of_a_write_graft_go_up_to_their_first_component() {
    let holes = [
        PathBuf::from("a/b"),
        PathBuf::from("a/c/d"),
        PathBuf::from("e"),
        PathBuf::new(),
    ];
    assert_eq!(
        writable_holes(&holes),
        [PathBuf::new(), PathBuf::from("a"), PathBuf::from("e")]
    );
}

/// The program reads a granted file, and the host moves it into a
/// directory with no grant.
const MOVED_OPEN_SCRIPT: &str = r#"exec > "$T/out" 2>&1
cat "$A/ok/f"
: > "$T/read"
i=0
while [ ! -e "$T/moved" ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done
cat "$A/no/f" 2>/dev/null || echo refused
"#;

/// An open that the grants gave once needs no check again, until the
/// node gets a new path. A rename on the host gives it one too.
#[test]
fn a_file_that_the_host_moves_is_checked_again_at_its_new_path() -> TestResult {
    if !ready() {
        return Ok(());
    }
    let tmp = tempfile::tempdir()?;
    let base = std::fs::canonicalize(tmp.path())?;
    let (ws, area) = (base.join("ws"), base.join("area"));
    std::fs::create_dir_all(area.join("ok"))?;
    std::fs::create_dir_all(area.join("no"))?;
    std::fs::create_dir(&ws)?;
    std::fs::write(area.join("ok/f"), "granted\n")?;

    let mut env = crate::build_env(&[]);
    env.insert("T".to_string(), ws.to_string_lossy().into_owned());
    env.insert("A".to_string(), area.to_string_lossy().into_owned());
    let mut config =
        crate::SandboxConfig::new(ws.clone(), crate::system_default_paths(), ws.clone())
            .with_env(env.clone())
            .with_network(crate::NetworkMode::LocalhostOnly);
    config
        .paths
        .read
        .push(area.join("ok").to_string_lossy().into_owned());
    config.file_areas = crate::FuseAreas::Listed(vec![area.clone()]);
    let args = vec!["-c".to_string(), MOVED_OPEN_SCRIPT.to_string()];
    let spawned = crate::linux::spawn_linux(
        &config,
        "sh",
        &args,
        &env,
        &crate::resolve_path_directories(),
    )?;
    let mut child = spawned.child;
    let result = (|| -> TestResult {
        wait_for(&ws.join("read"))?;
        std::fs::rename(area.join("ok/f"), area.join("no/f"))?;
        std::fs::write(ws.join("moved"), "")?;
        Ok(())
    })();
    if result.is_err() {
        // Unblock the program, so that the wait below ends.
        let _ = std::fs::write(ws.join("moved"), "");
    }
    let status = child.wait()?;
    drop(spawned.files);
    result?;
    let out = std::fs::read_to_string(ws.join("out"))?;
    assert!(status.success(), "the program failed: {status}\n{out}");
    assert_eq!(out, "granted\nrefused\n");
    Ok(())
}
