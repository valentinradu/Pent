//! The tests of the FUSE areas during a run: the grants, the questions of
//! each kind, the files of pent, and a file that the host moves.

use super::*;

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
    make_kinds_home(&home, &ws)?;
    let tool = home.join("bin/tool.sh");

    let text = |p: &Path| p.to_string_lossy().into_owned();
    let file = file_request;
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

    check_kinds_questions(&decider, &home, &ws)
}

/// Make the home directory and the workspace of
/// [`each_kind_asks_and_the_files_of_pent_are_hidden`].
fn make_kinds_home(home: &Path, ws: &Path) -> TestResult {
    for dir in ["docs", "private", "bin", ".config/pent", ".config/app"] {
        std::fs::create_dir_all(home.join(dir))?;
    }
    std::fs::create_dir(ws)?;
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
    Ok(())
}

/// Check the questions of [`each_kind_asks_and_the_files_of_pent_are_hidden`]
/// and the facts of their callers.
fn check_kinds_questions(decider: &FakeDecider, home: &Path, ws: &Path) -> TestResult {
    let text = |p: &Path| p.to_string_lossy().into_owned();
    let file = file_request;
    use pent_rules::FileKind::{List, Read, Write};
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
    assert_eq!(cwd.as_deref(), Some(text(ws).as_str()));
    Ok(())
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
