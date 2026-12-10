//! The tests of the grafts that pent makes by itself: the grants at the
//! start, an answer, the holes, and the child grafts of a width.

use super::*;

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
    make_grafts_home(&home, &ws)?;

    let text = |p: &Path| p.to_string_lossy().into_owned();
    let file = file_request;
    use pent_rules::FileKind::Read;
    let decider = Arc::new(grafts_decider(&home)?);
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

/// Make the home directory and the workspace of
/// [`the_grants_and_an_answer_become_grafts`].
fn make_grafts_home(home: &Path, ws: &Path) -> TestResult {
    for dir in ["proj", "ws2", "nograft", "xonly", "ans", "keep"] {
        std::fs::create_dir_all(home.join(dir))?;
    }
    std::fs::create_dir(ws)?;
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
    Ok(())
}

/// The decider of [`the_grants_and_an_answer_become_grafts`].
fn grafts_decider(home: &Path) -> Result<FakeDecider, Box<dyn std::error::Error>> {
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
    Ok(fake)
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
