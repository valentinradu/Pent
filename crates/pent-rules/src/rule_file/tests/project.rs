//! The project policy: it can only narrow, and `./` is its folder.

use super::*;
use crate::rule_file::project_policy;

#[test]
fn a_project_file_narrows_with_paths_in_its_folder() -> Result<(), RuleFileError> {
    let body = project_policy(
        "version = 2
[files]
deny.read = [\"./.env\", \"./secrets/**\", \"~/.aws/**\"]
deny.write = [\".\"]
[network]
default = \"ask\"
only = [\"*.crates.io\"]
deny = [\"ads.example\"]
",
        Path::new("/home/u/p"),
        home(),
    )?;
    let want = vec![
        file(
            FileKind::Read,
            PathWidth::Exact(path("/home/u/p/.env")),
            Decision::Deny,
        ),
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/p/secrets")),
            Decision::Deny,
        ),
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/.aws")),
            Decision::Deny,
        ),
        file(
            FileKind::Write,
            PathWidth::Exact(path("/home/u/p")),
            Decision::Deny,
        ),
        domain("ads.example", Decision::Deny),
    ];
    assert_eq!(body.rules, want);
    assert_eq!(body.defaults.network, Some(PolicyVerdict::Ask));
    assert!(body.only.get(Area::Network).is_some());
    // An inline table gets its `./` paths too.
    let inline = project_policy(
        "version = 2\nfiles = { deny = { write = [\".\"] } }\n",
        Path::new("/home/u/p"),
        home(),
    )?;
    assert_eq!(inline.rules, want.get(3..4).unwrap_or_default());
    Ok(())
}

#[test]
fn a_project_file_cannot_allow() {
    for (text, place, problem) in [
        (
            "version = 2\n[files]\nallow.read = [\"./x\"]\n",
            "files.allow",
            Problem::ProjectAllows,
        ),
        (
            "version = 2\n[network]\nallow = [\"a.com\"]\n",
            "network.allow",
            Problem::ProjectAllows,
        ),
        (
            "version = 2\n[network]\ndefault = \"allow\"\n",
            "network.default",
            Problem::ProjectAllows,
        ),
        (
            "version = 2\n[workspace.\"/p\".network]\ndeny = [\"a.com\"]\n",
            "workspace",
            Problem::UnknownKey,
        ),
        (
            "version = 2\n[program.x.network]\n",
            "program",
            Problem::UnknownKey,
        ),
    ] {
        match project_policy(text, Path::new("/home/u/p"), home()) {
            Err(RuleFileError::Entry {
                place: got,
                problem: p,
            }) => {
                assert_eq!((got.as_str(), p), (place, problem), "{text}");
            }
            other => panic!("{text}: {other:?}"),
        }
    }
    // A `./` path cannot leave its folder with `..`.
    assert!(matches!(
        project_policy(
            "version = 2\n[files]\ndeny.read = [\"./../x\"]\n",
            Path::new("/home/u/p"),
            home()
        ),
        Err(RuleFileError::Entry {
            problem: Problem::Value(_),
            ..
        })
    ));
}
