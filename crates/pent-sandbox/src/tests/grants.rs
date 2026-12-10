//! The tests of the automatic grants of a spawn: the search in PATH and
//! the directories that the binary gets.

use super::*;

#[test]
fn test_find_in_path() -> TestResult {
    let temp = tempfile::tempdir()?;
    let a = temp.path().join("a");
    let b = temp.path().join("b");
    std::fs::create_dir_all(&a)?;
    std::fs::create_dir_all(&b)?;
    std::fs::write(b.join("tool"), "")?;
    let path_env = format!("{}::{}", a.display(), b.display());
    assert_eq!(find_in_path("tool", &path_env), Some(b.join("tool")));
    assert_eq!(find_in_path("missing", &path_env), None);
    assert_eq!(
        find_in_path("./rel/tool", &path_env),
        Some(std::path::PathBuf::from("./rel/tool"))
    );
    Ok(())
}

/// A check for the home `/home/u`, run from `/home/u/proj`, with the
/// directories of pent at their default places.
fn check_of(home: &std::path::Path) -> GrantCheck {
    GrantCheck::new(&[home.to_path_buf()], &home.join("proj"), &[])
}

/// A directory that holds a location of the guard list gets no grant:
/// the list is the one of the classes of pentd, not a shorter copy.
#[test]
fn a_grant_never_covers_a_location_of_the_guard_list() {
    let home = std::path::Path::new("/home/u");
    let check = check_of(home);
    for dir in [
        ".config/gh",
        ".aws",
        ".ssh",
        ".config/pent",
        ".gnupg",
        ".kube",
    ] {
        assert!(check.is_too_broad(&home.join(dir)), "{dir}");
    }
    // `~/.pgpass` and `~/.vault-token` are files of the guard list: the
    // home directory holds them, and it is too broad anyway.
    assert!(check.is_too_broad(home));
    for dir in [".cargo/bin", ".local/share/fnm/bin", "proj/bin"] {
        assert!(!check.is_too_broad(&home.join(dir)), "{dir}");
    }
}

/// The check resolves a directory before the test: a relative one (the
/// `.` of `pent run ./script.sh` in the home) and a link into `~/.ssh`
/// get no grant, and a directory of pent under a moved
/// `XDG_CONFIG_HOME` is a directory of pent.
#[test]
fn a_grant_resolves_a_relative_or_linked_directory() -> TestResult {
    let temp = tempfile::tempdir()?;
    let home = std::fs::canonicalize(temp.path())?;
    std::fs::create_dir_all(home.join(".ssh"))?;
    std::fs::create_dir_all(home.join("proj"))?;
    std::os::unix::fs::symlink(home.join(".ssh"), home.join("proj/tools"))?;
    let check = GrantCheck::new(std::slice::from_ref(&home), &home, &[]);
    let script = std::path::Path::new("./script.sh");
    assert!(binary_grant_dirs(script, script, &check).is_empty());
    let linked = std::path::Path::new("proj/tools/missing");
    let in_proj = GrantCheck::new(std::slice::from_ref(&home), &home, &[]);
    assert!(binary_grant_dirs(linked, linked, &in_proj).is_empty());
    let pent = home.join("dot/config/pent");
    std::fs::create_dir_all(&pent)?;
    std::fs::create_dir_all(home.join("dot/config/bin"))?;
    let moved = GrantCheck::new(
        std::slice::from_ref(&home),
        &home,
        std::slice::from_ref(&pent),
    );
    let tool = home.join("dot/config/bin/tool");
    let dirs = binary_grant_dirs(&tool, &tool, &moved);
    assert!(
        !dirs.iter().any(|d| pent.starts_with(d)),
        "a grant covers the directory of pent: {dirs:?}"
    );
    Ok(())
}

/// With `--env HOME=...`, the real home directory keeps its guards
/// too: the check knows both homes.
#[test]
fn a_grant_checks_each_home_directory() {
    let (run, real) = (
        std::path::Path::new("/srv/alt"),
        std::path::Path::new("/home/u"),
    );
    let check = GrantCheck::new(&[run.to_path_buf(), real.to_path_buf()], real, &[]);
    for home in [run, real] {
        for dir in [".ssh", ".config/gh", ""] {
            let tool = home.join(dir).join("tool");
            assert!(
                binary_grant_dirs(&tool, &tool, &check).is_empty(),
                "{} got a grant",
                tool.display()
            );
        }
    }
}

/// With no home directory, the directories of pent still get no
/// grant.
#[test]
fn a_grant_without_a_home_never_covers_a_directory_of_pent() -> TestResult {
    let temp = tempfile::tempdir()?;
    let base = std::fs::canonicalize(temp.path())?;
    let pent = base.join("run/pent");
    std::fs::create_dir_all(pent.join("bin"))?;
    std::fs::create_dir_all(base.join("tools"))?;
    let check = GrantCheck::new(&[], &base, std::slice::from_ref(&pent));
    for tool in [pent.join("bin/tool"), pent.join("tool")] {
        let dirs = binary_grant_dirs(&tool, &tool, &check);
        assert!(
            !dirs
                .iter()
                .any(|d| pent.starts_with(d) || d.starts_with(&pent)),
            "a grant covers the directory of pent: {dirs:?}"
        );
    }
    // Another directory still gets its grant.
    let other = base.join("tools/tool");
    assert_eq!(
        binary_grant_dirs(&other, &other, &check),
        [base.join("tools")]
    );
    Ok(())
}

#[test]
fn test_binary_grant_dirs_never_home_or_local() {
    use std::path::Path;
    let home = Path::new("/home/u");
    // ~/.local/bin/tool -> ~/.local/share/tool/bin/tool
    let check = check_of(home);
    let dirs = binary_grant_dirs(
        Path::new("/home/u/.local/bin/tool"),
        Path::new("/home/u/.local/share/tool/bin/tool"),
        &check,
    );
    for d in &dirs {
        assert_ne!(d, Path::new("/home/u"));
        assert_ne!(d, Path::new("/home/u/.local"));
        assert!(!Path::new("/home/u/.ssh").starts_with(d));
    }
    assert!(dirs.contains(&std::path::PathBuf::from("/home/u/.local/bin")));
    assert!(dirs.contains(&std::path::PathBuf::from("/home/u/.local/share/tool/bin")));
    assert!(dirs.contains(&std::path::PathBuf::from("/home/u/.local/share/tool")));

    // A binary directly in $HOME/bin: $HOME is never granted.
    let dirs = binary_grant_dirs(
        Path::new("/home/u/bin/x"),
        Path::new("/home/u/bin/x"),
        &check,
    );
    assert!(!dirs.iter().any(|d| d == Path::new("/home/u")));

    // ~/.cargo/bin/x: ~/.cargo (direct child of $HOME) is not granted.
    let dirs = binary_grant_dirs(
        Path::new("/home/u/.cargo/bin/x"),
        Path::new("/home/u/.cargo/bin/x"),
        &check,
    );
    assert!(!dirs.iter().any(|d| d == Path::new("/home/u/.cargo")));

    // /bin/true: `/` is never granted.
    let none = GrantCheck::new(&[], Path::new("/"), &[]);
    let dirs = binary_grant_dirs(Path::new("/bin/true"), Path::new("/bin/true"), &none);
    assert!(!dirs.iter().any(|d| d == Path::new("/")));
}

#[test]
fn test_binary_grant_dirs_node_package() -> TestResult {
    let temp = tempfile::tempdir()?;
    let home = temp.path().join("home");
    let pkg = home.join(".npm-global/lib/node_modules/@scope/tool");
    std::fs::create_dir_all(pkg.join("dist"))?;
    std::fs::write(pkg.join("package.json"), "{}")?;
    std::fs::write(pkg.join("dist/cli.js"), "")?;
    let bin = home.join(".npm-global/bin");
    let check = GrantCheck::new(std::slice::from_ref(&home), &home, &[]);
    let dirs = binary_grant_dirs(&bin.join("tool"), &pkg.join("dist/cli.js"), &check);
    assert!(dirs.contains(&pkg), "package dir must be granted: {dirs:?}");
    assert!(dirs.contains(&bin));
    assert!(!dirs.contains(&home.join(".npm-global")));
    assert!(!dirs.iter().any(|d| d.ends_with("node_modules")));
    Ok(())
}
