//! The flags and the workspace that a project layer narrows.

use std::path::PathBuf;

use clap::Parser as _;
use pent_rules::{Layer, LayerSource, RuleSet};

use super::*;
use crate::cli::{Cli, Command};

fn run_args(argv: &[&str]) -> RunArgs {
    match Cli::try_parse_from(argv).unwrap().command {
        Command::Run(args) => args,
        _ => panic!("not a run"),
    }
}

fn policy(project: &str) -> Policy {
    let key: pent_rules::RuleKey = "k".parse().unwrap();
    let body = pent_rules::project_policy(project, Path::new("/srv/app"), None).unwrap();
    Policy {
        user: vec![Layer {
            source: LayerSource::Global,
            set: RuleSet::new(key.clone()),
        }],
        narrow: vec![Layer {
            source: LayerSource::Project(PathBuf::from("/srv/app")),
            set: body.into_set(key),
        }],
    }
}

#[test]
fn a_flag_that_a_project_narrows_leaves_the_static_lists() {
    let policy = policy(
        "version = 2
[files]
deny.read = [\"./secret\"]
[network]
deny = [\"bad.example\"]
[localhost]
only = [5432]
",
    );
    let mut args = run_args(&[
        "pent",
        "run",
        "--read",
        "/srv/app",
        "--read",
        "/srv/other",
        "--write",
        "lib",
        "--allow",
        "bad.example",
        "--allow",
        "good.example",
        "--localhost",
        "5432",
        "--localhost",
        "6379",
        "--",
        "true",
    ]);
    narrow_flags(&mut args, &policy, Path::new("/srv/app"));
    assert_eq!(args.read, [PathBuf::from("/srv/other")]);
    assert_eq!(args.write, [PathBuf::from("lib")]);
    assert_eq!(args.allow, ["good.example"]);
    assert_eq!(args.localhost, [std::num::NonZeroU16::new(5432).unwrap()]);
    assert!(workspace_narrowed(&policy, Path::new("/srv/app")));
    assert!(!workspace_narrowed(&policy, Path::new("/srv/app/lib")));
    assert!(!workspace_narrowed(&policy, Path::new("/srv/other")));
}

#[test]
fn no_project_changes_nothing() {
    let policy = Policy {
        user: Vec::new(),
        narrow: Vec::new(),
    };
    let mut args = run_args(&["pent", "run", "--allow", "a.example", "--", "true"]);
    narrow_flags(&mut args, &policy, Path::new("/srv"));
    assert_eq!(args.allow, ["a.example"]);
    assert!(!workspace_narrowed(&policy, Path::new("/srv")));
    let mut areas = vec![PathBuf::from("/srv")];
    add_area(&mut areas, Path::new("/srv/app"));
    add_area(&mut areas, Path::new("/tmp/ws"));
    assert_eq!(areas, [PathBuf::from("/srv"), PathBuf::from("/tmp/ws")]);
}

/// A flag path through a symbolic link is narrowed by the rule on the real
/// folder: Landlock grants the real directory.
#[test]
fn a_flag_path_through_a_link_is_narrowed_by_the_real_folder() {
    let root = tempfile::tempdir().unwrap();
    let real = std::fs::canonicalize(root.path()).unwrap().join("real");
    std::fs::create_dir_all(real.join("app")).unwrap();
    let link = real.with_file_name("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let key: pent_rules::RuleKey = "k".parse().unwrap();
    let app = real.join("app");
    let body = pent_rules::project_policy(
        "version = 2\n[files]\ndeny.read = [\"./.env\"]\n",
        &app,
        None,
    )
    .unwrap();
    let policy = Policy {
        user: vec![],
        narrow: vec![Layer {
            source: LayerSource::Project(app.clone()),
            set: body.into_set(key),
        }],
    };
    let through = link.join("app");
    let mut args = run_args(&[
        "pent",
        "run",
        "--read",
        through.to_str().unwrap(),
        "--",
        "true",
    ]);
    narrow_flags(&mut args, &policy, Path::new("/"));
    assert!(args.read.is_empty(), "{:?}", args.read);
}
