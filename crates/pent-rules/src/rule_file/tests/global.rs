//! The global policy: the sections for each program and for one program.

use super::*;
use crate::rule_file::GlobalPolicy;

#[test]
fn the_global_policy_has_a_default_section_and_program_sections() -> Result<(), RuleFileError> {
    let policy = GlobalPolicy::from_toml(
        "version = 2
[default.files]
deny.all = [\"~/.aws/**\"]

[default.network]
default = \"ask\"

[program.cargo.network]
allow = [\"*.crates.io\"]
only = [\"*.crates.io\", \"github.com\"]
",
        home(),
    )?;
    assert_eq!(
        policy.default.rules,
        vec![file(
            FileKind::List,
            PathWidth::Subtree(path("/home/u/.aws")),
            Decision::Deny
        )]
    );
    assert_eq!(policy.default.defaults.network, Some(PolicyVerdict::Ask));
    let cargo = policy
        .programs
        .get(&"cargo".parse().unwrap_or_else(|e| panic!("{e}")));
    let Some(cargo) = cargo else {
        panic!("no section for cargo: {policy:?}");
    };
    assert_eq!(cargo.rules.len(), 1);
    assert!(cargo.only.get(Area::Network).is_some());
    Ok(())
}

#[test]
fn a_bad_global_policy_names_its_place() {
    for (text, want) in [
        ("version = 2\n[files]\n", "files"),
        ("version = 2\n[default.netwrk]\n", "default.netwrk"),
        (
            "version = 2\n[program.\"a/b\".network]\n",
            "program.\"a/b\"",
        ),
        (
            "version = 2\n[program.cargo.network]\npermit = []\n",
            "program.cargo.network.permit",
        ),
    ] {
        let place = match GlobalPolicy::from_toml(text, home()) {
            Err(RuleFileError::Entry { place, .. }) => place,
            other => panic!("{text}: {other:?}"),
        };
        assert_eq!(place, want, "{text}");
    }
    assert_eq!(
        GlobalPolicy::from_toml("[default.files]\n", home()).err(),
        Some(RuleFileError::NoVersion)
    );
}
