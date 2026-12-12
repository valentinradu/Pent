use std::num::NonZeroU16;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use super::date::{civil_from_days, days_from_civil, MAX_SECS};
use super::entry::Group;
use super::*;
use crate::rule::{Decision, DomainWidth, FileKind, PathWidth, Rule, RulePath, Source, Target};

fn key() -> RuleKey {
    match "claude".parse() {
        Ok(key) => key,
        Err(e) => panic!("{e}"),
    }
}

fn at(secs: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
}

fn parse(text: &str) -> Result<RuleSet, RuleFileError> {
    RuleSet::from_toml(key(), text)
}

fn entry_error(text: &str) -> Option<EntryError> {
    match parse(text) {
        Err(RuleFileError::Entry { source, .. }) => Some(source),
        _ => None,
    }
}

const ONE_RULE: &str = "
version = 1
[[rule]]
kind = \"read\"
width = \"exact\"
path = \"/home/u/x\"
decision = \"allow\"
source = \"human\"
created = 2026-11-22T12:00:00Z
";

/// A rule with a workspace keeps it in the file and after a round
/// trip; a relative workspace or one with `..` is an error.
#[test]
fn a_workspace_survives_a_round_trip_and_must_be_absolute() {
    let text = format!("{ONE_RULE}workspace = \"/home/u/src/app\"\n");
    let set = match parse(&text) {
        Ok(set) => set,
        Err(e) => panic!("{e}"),
    };
    let workspace = set.rules.first().and_then(|r| r.workspace.clone());
    assert_eq!(
        workspace.as_ref().map(|w| w.as_path().to_path_buf()),
        Some(PathBuf::from("/home/u/src/app"))
    );
    let again = set.to_toml().and_then(|t| parse(&t));
    assert!(matches!(&again, Ok(a) if a.rules == set.rules), "{again:?}");
    assert!(set
        .to_toml()
        .is_ok_and(|t| t.contains("workspace = \"/home/u/src/app\"")));
    // A rule with no workspace writes no field.
    assert!(parse(ONE_RULE)
        .and_then(|s| s.to_toml())
        .is_ok_and(|t| !t.contains("workspace")));
    for bad in ["app", "/home/u/../x"] {
        let text = format!("{ONE_RULE}workspace = \"{bad}\"\n");
        assert!(entry_error(&text).is_some(), "{bad}");
    }
}

#[test]
fn each_kind_survives_a_round_trip() -> Result<(), Box<dyn std::error::Error>> {
    let path = |p: &str| RulePath::new(p);
    let rule = |target, decision, source, secs| Rule {
        target,
        decision,
        source,
        created: at(secs),
        workspace: None,
    };
    let set = RuleSet {
        key: key(),
        rules: vec![
            rule(
                Target::File {
                    kind: FileKind::List,
                    width: PathWidth::Exact(path("/home/u")?),
                },
                Decision::Allow,
                Source::Human,
                0,
            ),
            rule(
                Target::File {
                    kind: FileKind::Read,
                    width: PathWidth::Subtree(path("/home/u/.cargo")?),
                },
                Decision::Allow,
                Source::Human,
                1_795_000_000,
            ),
            rule(
                Target::File {
                    kind: FileKind::Write,
                    width: PathWidth::Exact(path("/home/u/a b \"c\"")?),
                },
                Decision::Deny,
                Source::Human,
                MAX_SECS,
            ),
            rule(
                Target::File {
                    kind: FileKind::Exec,
                    width: PathWidth::Subtree(path("/opt/tool")?),
                },
                Decision::Allow,
                Source::Human,
                951_782_400, // 2000-02-29
            ),
            rule(
                Target::Domain("**.cdn.example".parse()?),
                Decision::Allow,
                Source::Human,
                5,
            ),
            rule(
                Target::Domain("api.example.com".parse()?),
                Decision::Deny,
                Source::Human,
                6,
            ),
            rule(
                Target::UnixSocket(path("/run/user/1000/docker.sock")?),
                Decision::Deny,
                Source::Human,
                7,
            ),
            rule(
                Target::Localhost(NonZeroU16::new(5432).ok_or("port")?),
                Decision::Allow,
                Source::Human,
                8,
            ),
        ],
    };
    let text = set.to_toml()?;
    assert!(text.starts_with("# The rules of pent"), "{text}");
    assert!(text.contains("created = 2026-11-18T11:06:40Z"), "{text}");
    assert_eq!(RuleSet::from_toml(key(), &text)?, set);
    Ok(())
}

#[test]
fn an_empty_set_has_only_the_version() -> Result<(), RuleFileError> {
    let text = RuleSet::new(key()).to_toml()?;
    assert!(text.ends_with("version = 1\n"), "{text}");
    assert_eq!(parse(&text)?.rules, vec![]);
    Ok(())
}

#[test]
fn a_hand_edit_with_an_offset_and_comments_is_read() -> Result<(), RuleFileError> {
    let text = "
# my notes
version = 1

[[rule]]
kind = \"domain\"
domain = \"*.NPMJS.org\"   # the case does not matter
decision = \"allow\"
source = \"human\"
created = 2026-11-22T14:00:00+02:00
";
    let set = parse(text)?;
    assert_eq!(set.rules.len(), 1);
    let rule = set.rules.first().ok_or(RuleFileError::TimeOutOfRange)?;
    assert_eq!(
        rule.target,
        Target::Domain(
            "*.npmjs.org"
                .parse()
                .map_err(|_| RuleFileError::TimeOutOfRange)?
        )
    );
    assert_eq!(rule.created, at(1_795_348_800));
    assert_eq!(parse(ONE_RULE)?.rules.len(), 1);
    Ok(())
}

#[test]
fn an_unknown_field_is_an_error_that_names_it() {
    for (text, name) in [
        (format!("{ONE_RULE}colour = \"red\"\n"), "colour"),
        (format!("extra = 1\n{ONE_RULE}"), "extra"),
    ] {
        match parse(&text) {
            Err(e @ RuleFileError::Syntax(_)) => {
                assert!(e.to_string().contains(name), "{e}");
            }
            other => panic!("{name}: {other:?}"),
        }
    }
    let bad_kind = ONE_RULE.replace("\"read\"", "\"delete\"");
    match parse(&bad_kind) {
        Err(e @ RuleFileError::Syntax(_)) => assert!(e.to_string().contains("delete"), "{e}"),
        other => panic!("{other:?}"),
    }
}

/// The source `model` of the test builds with a judge gives an error that
/// says what to do, not a TOML error.
#[test]
fn the_source_model_is_an_error_that_says_what_to_do() {
    let model = ONE_RULE.replace("\"human\"", "\"model\"");
    let error = entry_error(&model);
    assert_eq!(error, Some(EntryError::ModelSource));
    assert!(error.is_some_and(|e| e.to_string().contains("delete the rule")));
    let agent = ONE_RULE.replace("\"human\"", "\"agent\"");
    assert!(parse(&agent).is_ok());
}

#[test]
fn a_field_of_another_kind_or_a_missing_field_is_an_error() {
    let with_port = ONE_RULE.replace("width", "port = 22\nwidth");
    assert_eq!(
        entry_error(&with_port),
        Some(EntryError::NotPermitted {
            field: "port",
            kind: Kind::Read
        })
    );
    let no_width = ONE_RULE.replace("width = \"exact\"\n", "");
    assert_eq!(
        entry_error(&no_width),
        Some(EntryError::Missing { field: "width" })
    );
    let socket = ONE_RULE.replace("\"read\"", "\"unix-socket\"");
    assert_eq!(
        entry_error(&socket),
        Some(EntryError::NotPermitted {
            field: "width",
            kind: Kind::UnixSocket
        })
    );
}

#[test]
fn bad_values_are_errors() {
    let relative = ONE_RULE.replace("/home/u/x", "home/u/x");
    assert!(matches!(
        entry_error(&relative),
        Some(EntryError::Value(RuleError::RelativePath(_)))
    ));
    let wide = "version = 1\n[[rule]]\nkind = \"domain\"\ndomain = \"*.com\"\n\
                    decision = \"allow\"\nsource = \"human\"\ncreated = 2026-11-22T12:00:00Z\n";
    assert!(matches!(
        entry_error(wide),
        Some(EntryError::Value(RuleError::InvalidDomain(
            crate::DomainNameError::WildcardTooWide(_)
        )))
    ));
    for date in [
        "2026-11-22",
        "2026-11-22T12:00:00",
        "12:00:00",
        "2026-02-30T12:00:00Z",
        "1969-12-31T23:59:59Z",
        // 9999-12-31T23:59:59-01:00 is after the last second in UTC, so
        // a save could not write it.
        "9999-12-31T23:59:59-01:00",
    ] {
        let text = ONE_RULE.replace("2026-11-22T12:00:00Z", date);
        assert!(
            matches!(entry_error(&text), Some(EntryError::Date(_)))
                || matches!(parse(&text), Err(RuleFileError::Syntax(_))),
            "{date}: {:?}",
            parse(&text)
        );
    }
    let zero_port = "version = 1\n[[rule]]\nkind = \"localhost\"\nport = 0\n\
                         decision = \"allow\"\nsource = \"human\"\ncreated = 2026-11-22T12:00:00Z\n";
    assert!(matches!(parse(zero_port), Err(RuleFileError::Syntax(_))));
    let decision = ONE_RULE.replace("\"allow\"", "\"maybe\"");
    assert!(matches!(parse(&decision), Err(RuleFileError::Syntax(_))));
}

#[test]
fn the_version_must_be_known() {
    assert_eq!(
        parse(&ONE_RULE.replace("version = 1", "version = 2")),
        Err(RuleFileError::Version(2))
    );
    // A newer file with a new field gives the version error, not an
    // unknown field.
    let newer = format!("{}expires = 2027-01-01T00:00:00Z\n", ONE_RULE)
        .replace("version = 1", "version = 2");
    assert_eq!(parse(&newer), Err(RuleFileError::Version(2)));
    assert!(matches!(parse(""), Err(RuleFileError::Syntax(_))));
}

#[test]
fn a_fraction_of_a_second_is_dropped_on_the_load() -> Result<(), RuleFileError> {
    let text = ONE_RULE.replace("12:00:00Z", "12:00:00.5Z");
    let set = parse(&text)?;
    let rule = set.rules.first().ok_or(RuleFileError::TimeOutOfRange)?;
    assert_eq!(rule.created, at(1_795_348_800));
    // A load, a save and a load give the same rules.
    assert_eq!(parse(&set.to_toml()?)?, set);
    assert_eq!(parse(&set.update_toml(&text)?)?, set);
    Ok(())
}

#[test]
fn a_time_out_of_range_cannot_be_written() -> Result<(), RuleError> {
    let mut set = RuleSet::new(key());
    set.rules.push(Rule {
        target: Target::Localhost(NonZeroU16::MIN),
        decision: Decision::Allow,
        source: Source::Human,
        created: at(MAX_SECS + 1),
        workspace: None,
    });
    assert_eq!(set.to_toml(), Err(RuleFileError::TimeOutOfRange));
    Ok(())
}

/// A file that a user edited: a header, a comment above each rule, an
/// inline comment, a domain in upper case and a trailing comment.
const EDITED: &str = "\
# my header
version = 1

# keep me
[[rule]]
kind = \"localhost\"
port = 22 # ssh
decision = \"allow\"
source = \"human\"
created = 2026-11-22T12:00:00Z

# drop me
[[rule]]
kind = \"localhost\"
port = 23
decision = \"allow\"
source = \"human\"
created = 2026-11-22T12:00:00Z

# also keep me
[[rule]]
kind = \"domain\"
domain = \"API.Example.COM\"
decision = \"deny\"
source = \"human\"
created = 2026-11-22T12:00:00Z

# trailing note
";

fn port_rule(port: u16, secs: u64) -> Rule {
    Rule {
        target: Target::Localhost(NonZeroU16::new(port).unwrap_or(NonZeroU16::MIN)),
        decision: Decision::Allow,
        source: Source::Human,
        created: at(secs),
        workspace: None,
    }
}

#[test]
fn an_update_keeps_the_comments_and_the_form_of_each_kept_rule() -> Result<(), RuleFileError> {
    let mut set = parse(EDITED)?;
    set.rules.remove(1);
    set.rules.push(port_rule(5432, 7));
    let text = set.update_toml(EDITED)?;

    for kept in [
        "# my header",
        "# keep me",
        "port = 22 # ssh",
        "# also keep me",
        "domain = \"API.Example.COM\"",
        "# trailing note",
    ] {
        assert!(text.contains(kept), "{kept:?} is lost:\n{text}");
    }
    assert!(!text.contains("# drop me"), "{text}");
    assert!(!text.contains("port = 23"), "{text}");
    // The kept rules stay in their place, and the new rule comes last.
    let order: Vec<_> = ["port = 22", "API.Example.COM", "port = 5432"]
        .iter()
        .map(|s| text.find(s))
        .collect();
    assert!(order.windows(2).all(|w| w[0] < w[1]), "{text}");
    assert_eq!(parse(&text)?, set);
    Ok(())
}

#[test]
fn an_update_with_no_change_gives_the_same_text() -> Result<(), RuleFileError> {
    assert_eq!(parse(EDITED)?.update_toml(EDITED)?, EDITED);
    Ok(())
}

#[test]
fn an_update_keeps_one_table_for_each_copy_of_a_rule() -> Result<(), RuleFileError> {
    // Two equal rules in the file and one in the set: one table stays.
    let twice = format!("{ONE_RULE}{}", &ONE_RULE["\nversion = 1".len()..]);
    let mut set = parse(&twice)?;
    assert_eq!(set.rules.len(), 2);
    set.rules.pop();
    let text = set.update_toml(&twice)?;
    assert_eq!(text.matches("[[rule]]").count(), 1, "{text}");
    assert_eq!(parse(&text)?, set);
    Ok(())
}

#[test]
fn an_update_with_equal_rules_keeps_the_first_copies() -> Result<(), RuleFileError> {
    let a = port_rule(22, 1);
    let b = port_rule(80, 2);
    let mut set = RuleSet::new(key());
    set.rules = vec![a.clone(), b.clone(), a.clone(), b.clone()];
    let text = set.to_toml()?;
    // Remove the first copy of `a`: the file keeps the first copy and
    // drops the second, with the same rules in another order.
    set.rules.remove(0);
    let after = parse(&set.update_toml(&text)?)?;
    assert_eq!(after.rules, vec![a, b.clone(), b]);
    Ok(())
}

#[test]
fn an_update_to_no_rules_keeps_the_other_comments() -> Result<(), RuleFileError> {
    let text = RuleSet::new(key()).update_toml(EDITED)?;
    assert_eq!(text, "# my header\nversion = 1\n\n# trailing note\n");
    assert!(parse(&text)?.rules.is_empty());
    Ok(())
}

#[test]
fn an_update_of_an_inline_array_writes_tables() -> Result<(), RuleFileError> {
    let inline = "version = 1\nrule = [{kind = \"localhost\", port = 22, \
                      decision = \"allow\", source = \"human\", created = 2026-11-22T12:00:00Z}]\n";
    let mut set = parse(inline)?;
    set.rules.push(port_rule(80, 9));
    let text = set.update_toml(inline)?;
    assert_eq!(text.matches("[[rule]]").count(), 2, "{text}");
    assert_eq!(parse(&text)?, set);
    Ok(())
}

#[test]
fn an_update_refuses_a_file_that_is_not_valid() {
    let set = RuleSet::new(key());
    assert!(matches!(
        set.update_toml("version = 1\ncolour = 1\n"),
        Err(RuleFileError::Syntax(_))
    ));
    assert!(matches!(
        set.update_toml(&ONE_RULE.replace("/home/u/x", "x")),
        Err(RuleFileError::Entry { .. })
    ));
}

#[test]
fn each_kind_maps_to_its_group_and_back() {
    let kinds = [
        Kind::List,
        Kind::Read,
        Kind::Write,
        Kind::Exec,
        Kind::Domain,
        Kind::UnixSocket,
        Kind::Localhost,
    ];
    let path = RulePath::new("/x").unwrap_or_else(|e| panic!("{e}"));
    for kind in kinds {
        let target = match kind.group() {
            Group::File(file_kind) => Target::File {
                kind: file_kind,
                width: PathWidth::Exact(path.clone()),
            },
            Group::Domain => Target::Domain(DomainWidth::Exact(
                "a.example".parse().unwrap_or_else(|e| panic!("{e}")),
            )),
            Group::UnixSocket => Target::UnixSocket(path.clone()),
            Group::Localhost => Target::Localhost(NonZeroU16::MIN),
        };
        assert_eq!(Kind::of_target(&target), kind);
    }
}

#[test]
fn the_date_functions_agree() {
    for days in [0, 59, 60, 365, 10_957, 11_016, 20_414, 2_932_896] {
        let (y, m, d) = civil_from_days(days);
        assert_eq!(days_from_civil(y, m, d), days, "{y}-{m}-{d}");
    }
    assert_eq!(civil_from_days(11_016), (2000, 2, 29));
}
