use super::*;

#[test]
fn test_sandbox_paths_merge() {
    let base = SandboxPaths {
        traversal: vec!["/".to_string()],
        read: vec!["/usr/lib".to_string()],
        execute: vec!["/usr/bin".to_string()],
        read_write: vec!["/tmp".to_string()],
    };
    let extra = SandboxPaths {
        traversal: vec![],
        read: vec!["/opt/foo".to_string()],
        execute: vec!["/usr/bin".to_string(), "/usr/local/bin".to_string()],
        read_write: vec!["/tmp".to_string(), "/var".to_string()],
    };
    let merged = base.merge(extra);
    assert_eq!(merged.traversal, vec!["/"]);
    assert_eq!(merged.read, vec!["/usr/lib", "/opt/foo"]);
    // /usr/bin deduplicated
    assert_eq!(merged.execute, vec!["/usr/bin", "/usr/local/bin"]);
    // /tmp deduplicated
    assert_eq!(merged.read_write, vec!["/tmp", "/var"]);
}

#[test]
fn test_sandbox_paths_expand_paths() {
    let paths = SandboxPaths {
        traversal: vec!["/".to_string()],
        read: vec!["/usr/lib".to_string()],
        execute: vec!["/usr/bin".to_string()],
        read_write: vec!["/tmp".to_string()],
    };
    let (traversal, read, execute, read_write) = paths.expand_paths();
    assert_eq!(traversal, vec![(PathBuf::from("/"), false)]);
    assert_eq!(read, vec![(PathBuf::from("/usr/lib"), false)]);
    assert_eq!(execute, vec![(PathBuf::from("/usr/bin"), false)]);
    assert_eq!(read_write, vec![(PathBuf::from("/tmp"), false)]);
}

#[test]
fn test_validate_no_rw_globs() {
    let ok = SandboxPaths {
        read_write: vec!["~/.claude.json".to_string()],
        ..Default::default()
    };
    assert!(ok.validate_no_rw_globs().is_ok());
    let bad = SandboxPaths {
        read_write: vec!["~/.claude.json*".to_string()],
        ..Default::default()
    };
    let err = bad.validate_no_rw_globs().unwrap_err();
    assert_eq!(err.entry, "~/.claude.json*");
    assert!(err.to_string().contains("glob"));
}

#[test]
fn test_expand_tilde() {
    let home = Path::new("/home/u");
    assert_eq!(expand_tilde(Path::new("~"), Some(home)), home);
    assert_eq!(
        expand_tilde(Path::new("~/a/b"), Some(home)),
        PathBuf::from("/home/u/a/b")
    );
    assert_eq!(
        expand_tilde(Path::new("~other/a"), Some(home)),
        PathBuf::from("~other/a")
    );
    assert_eq!(
        expand_tilde(Path::new("/a"), Some(home)),
        PathBuf::from("/a")
    );
    assert_eq!(expand_tilde(Path::new("~/a"), None), PathBuf::from("~/a"));
}

#[test]
fn test_resolve_relative() {
    let mut paths = SandboxPaths {
        read_write: ["out", "../up", "/abs", "~/h", "g*"]
            .iter()
            .map(ToString::to_string)
            .collect(),
        ..Default::default()
    };
    paths.resolve_relative(Path::new("/ws"));
    assert_eq!(
        paths.read_write,
        vec!["/ws/out", "/ws/../up", "/abs", "~/h", "/ws/g*"]
    );
}

/// A lone `~` expands to the home directory, with no separator at the
/// end. A path under `~` keeps the rest of the path.
#[test]
fn test_expand_tilde_gives_the_home_directory_without_a_trailing_separator() {
    let home = Path::new("/home/u");
    assert_eq!(
        expand_tilde(Path::new("~"), Some(home)).as_os_str(),
        home.as_os_str()
    );
    assert_eq!(
        expand_tilde(Path::new("~/a/b"), Some(home)),
        PathBuf::from("/home/u/a/b")
    );
    assert_eq!(
        expand_tilde(Path::new("~other/a"), Some(home)),
        PathBuf::from("~other/a"),
        "only the component \"~\" expands"
    );
    assert_eq!(
        expand_tilde(Path::new("~/a"), None),
        PathBuf::from("~/a"),
        "the path stays when the home directory is not known"
    );
}

/// [`expand_and_join`] expands `~`, keeps an absolute path and joins a
/// relative path to the base.
#[test]
fn expand_and_join_expands_the_tilde_and_joins_a_relative_path() {
    let home = Some(Path::new("/home/u"));
    let base = Path::new("/ws");
    let join = |p: &str| expand_and_join_with(Path::new(p), home, base);
    assert_eq!(join("~").as_os_str(), "/home/u");
    assert_eq!(join("~/x"), PathBuf::from("/home/u/x"));
    assert_eq!(join("/abs/x"), PathBuf::from("/abs/x"));
    assert_eq!(join("rel/x"), PathBuf::from("/ws/rel/x"));
    assert_eq!(
        join("~other/x"),
        PathBuf::from("/ws/~other/x"),
        "only the component \"~\" expands"
    );
    assert_eq!(
        join("").as_os_str(),
        "/ws",
        "an empty path gives the base, with no separator at the end"
    );
    assert_eq!(
        join("../up").as_os_str(),
        "/ws/../up",
        "the function does not remove `..`"
    );
    assert_eq!(
        expand_and_join_with(Path::new("~/x"), None, base),
        PathBuf::from("/ws/~/x"),
        "without a home directory the `~` stays"
    );
}

/// The `HOME` of the run wins over the home directory of the user. A
/// relative `HOME` of the run is below the working directory of the
/// child.
#[test]
fn child_home_takes_the_home_of_the_run_first() {
    let user = || Some(PathBuf::from("/home/u"));
    let cwd = Path::new("/ws");
    assert_eq!(
        child_home_with(Some("/run/h"), user(), cwd),
        Some(PathBuf::from("/run/h"))
    );
    assert_eq!(child_home_with(None, user(), cwd), user());
    assert_eq!(
        child_home_with(Some("h"), user(), cwd),
        Some(PathBuf::from("/ws/h")),
        "a relative HOME of the run is below the working directory"
    );
    assert_eq!(
        child_home_with(Some(""), user(), cwd),
        None,
        "an empty HOME of the run is no home directory"
    );
    assert_eq!(child_home_with(None, Some(PathBuf::from("rel")), cwd), None);
    assert_eq!(child_home_with(None, None, cwd), None);
}

/// [`expand_tilde`] expands a leading `~` and keeps every other path.
#[test]
fn test_expand_tilde_keeps_an_absolute_path_and_expands_a_tilde() {
    let home = Some(Path::new("/home/u"));
    assert_eq!(
        expand_tilde(Path::new("/abs/x"), home),
        PathBuf::from("/abs/x")
    );
    assert_eq!(
        expand_tilde(Path::new("relative/x"), home),
        PathBuf::from("relative/x")
    );
    assert_eq!(
        expand_tilde(Path::new("~/x"), home),
        PathBuf::from("/home/u/x")
    );
    // Without a home directory the path does not change.
    assert_eq!(expand_tilde(Path::new("~/x"), None), PathBuf::from("~/x"));
}
