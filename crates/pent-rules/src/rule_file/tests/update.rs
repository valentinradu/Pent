//! The update: it keeps the comments and the form of each kept line.

use super::*;

/// A file that a user edited: a header, comments in and above the lists,
/// an inline comment and a list on one line.
const EDITED: &str = "# My rules for cargo.
version = 2

# The registry.
[files]
allow.read = [
    # the cache
    \"~/.cargo/registry/**\",
    \"~/.rustup/**\",  # the toolchains
]

[network]
allow = [\"crates.io\", \"static.crates.io\"]  # one line
";

#[test]
fn an_update_keeps_the_comments_and_the_form_of_each_kept_line() -> Result<(), RuleFileError> {
    let mut set = parse(EDITED)?;
    // Remove the toolchains and one domain; add a port.
    set.rules.retain(|r| {
        !matches!(&r.target, Target::File { width: PathWidth::Subtree(p), .. } if p.as_path().ends_with(".rustup"))
            && r.target.to_string() != "domain static.crates.io"
    });
    set.rules.push(port(5432));
    let text = update(&set, EDITED)?;
    let want = "# My rules for cargo.
version = 2

# The registry.
[files]
allow.read = [
    # the cache
    \"~/.cargo/registry/**\",  # the toolchains
]

[network]
allow = [\"crates.io\"]  # one line

[localhost]
allow = [
    # added 2026-12-12
    5432,
]
";
    assert_eq!(text, want);
    assert!(same_rules(&parse(&text)?.rules, &set.rules));
    Ok(())
}

#[test]
fn an_update_with_no_change_gives_the_same_text() -> Result<(), RuleFileError> {
    let set = parse(EDITED)?;
    assert_eq!(update(&set, EDITED)?, EDITED);
    Ok(())
}

#[test]
fn an_added_line_goes_on_its_own_line_below_its_date() -> Result<(), RuleFileError> {
    let mut set = parse(EDITED)?;
    set.rules.push(domain("github.com", Decision::Allow));
    let text = update(&set, EDITED)?;
    assert!(
        text.contains(
            "allow = [\n    \"crates.io\",\n    \"static.crates.io\",\n    # added 2026-12-12\n    \"github.com\",\n]"
        ),
        "{text}"
    );
    assert!(same_rules(&parse(&text)?.rules, &set.rules));
    Ok(())
}

#[test]
fn an_update_keeps_one_line_for_each_copy_of_a_rule() -> Result<(), RuleFileError> {
    let text = "version = 2\n[network]\nallow = [\"a.com\", \"a.com\", \"b.com\"]\n";
    let mut set = parse(text)?;
    assert_eq!(set.rules.len(), 3);
    // One copy of a.com goes: the first line stays.
    if let Some(i) = set
        .rules
        .iter()
        .position(|r| r.target.to_string() == "domain a.com")
    {
        set.rules.remove(i);
    }
    let after = update(&set, text)?;
    assert!(same_rules(&parse(&after)?.rules, &set.rules), "{after}");
    Ok(())
}

/// `allow.all` is a write and an exec. When one of them goes, the line
/// goes, and the other one gets its own line.
#[test]
fn a_line_with_two_rules_splits_when_one_goes() -> Result<(), RuleFileError> {
    let text = "version = 2\n[files]\nallow.all = [\"/w/**\"]\n";
    let mut set = parse(text)?;
    set.rules.retain(|r| {
        !matches!(
            r.target,
            Target::File {
                kind: FileKind::Write,
                ..
            }
        )
    });
    let after = update(&set, text)?;
    assert!(!after.contains("allow.all"), "{after}");
    assert!(after.contains("allow.exec"), "{after}");
    assert!(same_rules(&parse(&after)?.rules, &set.rules));
    Ok(())
}

#[test]
fn an_update_to_no_rules_drops_the_empty_lists_and_keeps_the_comments() -> Result<(), RuleFileError>
{
    let set = RuleSet::new(key());
    let after = update(&set, EDITED)?;
    assert_eq!(
        after,
        "# My rules for cargo.\nversion = 2\n\n# The registry.\n[files]\n"
    );
    assert!(parse(&after)?.rules.is_empty());
    Ok(())
}

#[test]
fn an_update_sets_and_removes_a_default() -> Result<(), RuleFileError> {
    let mut set = parse(EDITED)?;
    set.defaults.network = Some(PolicyVerdict::Deny);
    let text = update(&set, EDITED)?;
    assert!(text.contains("[network]\nallow = [\"crates.io\", \"static.crates.io\"]  # one line\ndefault = \"deny\"\n"), "{text}");
    assert_eq!(parse(&text)?.defaults, set.defaults);
    set.defaults.network = None;
    assert_eq!(update(&set, &text)?, EDITED);
    Ok(())
}

/// A workspace that the file writes as an absolute path keeps its section.
#[test]
fn an_added_rule_of_a_workspace_goes_to_its_section() -> Result<(), RuleFileError> {
    let text = "version = 2\n[workspace.\"/home/u/p\".network]\nallow = [\"a.com\"]\n";
    let mut set = parse(text)?;
    set.rules.push(Rule {
        workspace: Some(path("/home/u/p")),
        ..domain("b.com", Decision::Allow)
    });
    let after = update(&set, text)?;
    assert_eq!(after.matches("[workspace.").count(), 1, "{after}");
    assert!(same_rules(&parse(&after)?.rules, &set.rules));
    Ok(())
}

#[test]
fn an_update_of_an_inline_table_stays_inline() -> Result<(), RuleFileError> {
    let text = "version = 2\nnetwork = { allow = [\"a.com\"] }\n";
    let mut set = parse(text)?;
    set.rules.push(domain("b.com", Decision::Deny));
    let after = update(&set, text)?;
    assert!(after.contains("network = { allow = ["), "{after}");
    assert!(same_rules(&parse(&after)?.rules, &set.rules));
    Ok(())
}

#[test]
fn an_update_refuses_a_file_that_is_not_valid() {
    let set = RuleSet::new(key());
    for bad in [
        "version = 2\n[files\n",
        "version = 1\n",
        "version = 2\n[x]\n",
    ] {
        assert!(update(&set, bad).is_err(), "{bad}");
    }
}

#[test]
fn a_path_that_the_file_cannot_hold_is_an_error() {
    let mut set = RuleSet::new(key());
    set.rules.push(file(
        FileKind::Read,
        PathWidth::Exact(path("/x/**")),
        Decision::Allow,
    ));
    assert!(matches!(
        set.to_toml(home(), now()),
        Err(RuleFileError::Entry {
            problem: Problem::Pattern,
            ..
        })
    ));
}

#[test]
fn the_date_is_in_utc_from_1970_to_9999() {
    let at = |secs| format_date(SystemTime::UNIX_EPOCH + Duration::from_secs(secs));
    assert_eq!(at(0).as_deref(), Some("1970-01-01T00:00:00Z"));
    assert_eq!(at(951_782_400).as_deref(), Some("2000-02-29T00:00:00Z"));
    assert_eq!(at(1_797_033_600).as_deref(), Some("2026-12-12T00:00:00Z"));
    assert_eq!(at(253_402_300_799).as_deref(), Some("9999-12-31T23:59:59Z"));
    assert_eq!(at(253_402_300_800), None);
}

#[test]
fn an_update_keeps_an_only_list_and_writes_a_new_one() -> Result<(), RuleFileError> {
    let text = "version = 2\n[network]\n# Only the registry.\nonly = [\"*.crates.io\"]\n";
    let mut set = parse(text)?;
    set.rules.push(domain("index.crates.io", Decision::Allow));
    let after = update(&set, text)?;
    assert!(
        after.contains("# Only the registry.\nonly = [\"*.crates.io\"]"),
        "{after}"
    );
    assert_eq!(parse(&after)?.only, set.only);
    // A changed list gets its new value, and a removed list goes.
    set.only.set(
        Area::Localhost,
        Some(vec![Target::Localhost(NonZeroU16::MIN)]),
    );
    set.only.set(Area::Network, None);
    let after = update(&set, text)?;
    assert_eq!(parse(&after)?.only, set.only, "{after}");
    assert!(!after.contains("crates.io\"]"), "{after}");
    Ok(())
}
