//! The effective verdict of the layers: a table of layers with the
//! expected verdicts, and the whole check for the static layers.

use std::path::{Path, PathBuf};

use super::*;
use crate::rule::{Area, DomainName, RuleKey};

fn set(text: &str) -> RuleSet {
    let key: RuleKey = "k".parse().unwrap();
    RuleSet::from_toml(
        key,
        &format!("version = 2\n{text}"),
        Some(Path::new("/home/u")),
    )
    .unwrap()
}

fn layer(source: LayerSource, text: &str) -> Layer {
    Layer {
        source,
        set: set(text),
    }
}

fn project(text: &str) -> Layer {
    layer(LayerSource::Project(PathBuf::from("/p")), text)
}

fn name(text: &str) -> DomainName {
    text.parse().unwrap()
}

/// The verdict and the source of the verdict of `policy` for `domain`.
fn domain_verdict(policy: &Policy, domain: &str) -> Option<(PolicyVerdict, LayerSource)> {
    let name = name(domain);
    policy
        .verdict(&Access::Domain(&name), Sensitivity::Normal)
        .map(|e| (e.verdict, e.layer.source.clone()))
}

/// One row of a table: the flags, the project, the domain and the expected
/// verdict.
type Row<'a> = (
    &'a str,
    &'a str,
    &'a str,
    Option<(PolicyVerdict, LayerSource)>,
);

#[test]
fn the_strictest_layer_wins_and_a_project_never_allows() {
    use LayerSource::{Flags, Global, Project};
    use PolicyVerdict::{Allow, Ask, Deny};
    let p = Project(PathBuf::from("/p"));
    let global = "[network]\nallow = [\"a.com\", \"b.com\", \"c.com\"]\ndeny = [\"d.com\"]\n";
    let table: &[Row<'_>] = &[
        // (flags, project, domain, expected)
        ("", "", "a.com", Some((Allow, Global))),
        ("", "", "x.com", None),
        ("", "", "d.com", Some((Deny, Global))),
        // A flag comes before the global layer.
        (
            "[network]\nallow = [\"d.com\"]\n",
            "",
            "d.com",
            Some((Allow, Flags)),
        ),
        // A project deny wins over an allow of the user, also of a flag.
        (
            "",
            "[network]\ndeny = [\"a.com\"]\n",
            "a.com",
            Some((Deny, p.clone())),
        ),
        (
            "[network]\nallow = [\"x.com\"]\n",
            "[network]\ndeny = [\"x.com\"]\n",
            "x.com",
            Some((Deny, p.clone())),
        ),
        // `only` refuses each other name, and allows nothing itself.
        (
            "",
            "[network]\nonly = [\"a.com\", \"y.com\"]\n",
            "b.com",
            Some((Deny, p.clone())),
        ),
        (
            "",
            "[network]\nonly = [\"a.com\", \"y.com\"]\n",
            "a.com",
            Some((Allow, Global)),
        ),
        (
            "",
            "[network]\nonly = [\"a.com\", \"y.com\"]\n",
            "y.com",
            None,
        ),
        // A project default of `ask` makes an allow of the user ask.
        (
            "",
            "[network]\ndefault = \"ask\"\n",
            "c.com",
            Some((Ask, p.clone())),
        ),
        (
            "",
            "[network]\ndefault = \"deny\"\n",
            "c.com",
            Some((Deny, p.clone())),
        ),
        // A deny of the user stays a deny under a project `ask`.
        (
            "",
            "[network]\ndefault = \"ask\"\n",
            "d.com",
            Some((Deny, Global)),
        ),
    ];
    for (flags, narrow, domain, want) in table {
        let policy = Policy {
            user: vec![layer(Flags, flags), layer(Global, global)],
            narrow: vec![project(narrow)],
        };
        assert_eq!(
            &domain_verdict(&policy, domain),
            want,
            "flags {flags:?}, project {narrow:?}, {domain}"
        );
    }
}

#[test]
fn a_default_applies_only_where_no_rule_names_the_access() {
    let policy = Policy {
        user: vec![layer(
            LayerSource::Global,
            "[network]\ndefault = \"deny\"\nallow = [\"a.com\"]\n",
        )],
        narrow: Vec::new(),
    };
    assert_eq!(
        domain_verdict(&policy, "a.com"),
        Some((PolicyVerdict::Allow, LayerSource::Global))
    );
    assert_eq!(
        domain_verdict(&policy, "b.com"),
        Some((PolicyVerdict::Deny, LayerSource::Global))
    );
    let name = name("b.com");
    let found = policy
        .verdict(&Access::Domain(&name), Sensitivity::Normal)
        .unwrap();
    assert_eq!(found.why, Why::Default(Area::Network));
}

#[test]
fn a_sensitive_access_needs_an_exact_allow_and_ignores_an_allow_default() {
    let policy = Policy {
        user: vec![layer(
            LayerSource::Global,
            "[files]\ndefault = \"allow\"\nallow.read = [\"~/.ssh/**\", \"~/.ssh/config\"]\n",
        )],
        narrow: Vec::new(),
    };
    let key = crate::RulePath::new("/home/u/.ssh/id").unwrap();
    let config = crate::RulePath::new("/home/u/.ssh/config").unwrap();
    let read = |path| Access::File {
        kind: crate::FileKind::Read,
        path,
    };
    assert!(policy
        .verdict(&read(&key), Sensitivity::Sensitive)
        .is_none());
    assert_eq!(
        policy
            .verdict(&read(&config), Sensitivity::Sensitive)
            .map(|e| e.verdict),
        Some(PolicyVerdict::Allow)
    );
    assert_eq!(
        policy
            .verdict(&read(&key), Sensitivity::Normal)
            .map(|e| e.verdict),
        Some(PolicyVerdict::Allow)
    );
}

#[test]
fn a_rule_is_whole_only_when_no_layer_narrows_its_width() {
    let global = layer(
        LayerSource::Global,
        "[network]\nallow = [\"**.example.com\", \"a.org\"]\n",
    );
    let rule = |text: &str| Rule {
        target: Target::Domain(text.parse().unwrap()),
        decision: Decision::Allow,
        workspace: None,
    };
    let wide = rule("**.example.com");
    let exact = rule("a.org");
    let policy = |narrow: &str| Policy {
        user: vec![layer(LayerSource::Flags, ""), global.clone()],
        narrow: vec![project(narrow)],
    };
    let user = Grantor::User(1);
    assert!(policy("").is_whole(&wide, user));
    // A deny inside the width.
    let p = policy("[network]\ndeny = [\"x.example.com\"]\n");
    assert!(!p.is_whole(&wide, user));
    assert!(p.is_whole(&exact, user));
    // An `only` list that holds only a part of the width.
    let p = policy("[network]\nonly = [\"*.example.com\", \"a.org\"]\n");
    assert!(!p.is_whole(&wide, user));
    assert!(p.is_whole(&exact, user));
    let p = policy("[network]\nonly = [\"**.example.com\"]\n");
    assert!(p.is_whole(&wide, user));
    assert!(!p.is_whole(&exact, user));
    // A default of `ask` stops a rule of the user, not an answer.
    let p = policy("[network]\ndefault = \"ask\"\n");
    assert!(!p.is_whole(&exact, user));
    assert!(p.is_whole(&exact, Grantor::Answer));
    let p = policy("[network]\ndefault = \"deny\"\n");
    assert!(!p.is_whole(&exact, Grantor::Answer));
    // A deny rule is never whole.
    let deny = Rule {
        decision: Decision::Deny,
        ..exact
    };
    assert!(!policy("").is_whole(&deny, user));
}

#[test]
fn an_answer_is_not_whole_under_a_deny_of_the_user() {
    let policy = Policy {
        user: vec![layer(
            LayerSource::Global,
            "[files]\ndeny.read = [\"~/p/secret/**\"]\n",
        )],
        narrow: Vec::new(),
    };
    let answer = Rule {
        target: Target::File {
            kind: crate::FileKind::Read,
            width: crate::PathWidth::Subtree(crate::RulePath::new("/home/u/p").unwrap()),
        },
        decision: Decision::Allow,
        workspace: None,
    };
    assert!(!policy.is_whole(&answer, Grantor::Answer));
}

#[test]
fn a_domain_width_is_within_another() {
    let w = |t: &str| t.parse::<crate::DomainWidth>().unwrap();
    assert!(w("a.example.com").within(&w("*.example.com")));
    assert!(w("*.example.com").within(&w("**.example.com")));
    assert!(w("*.a.example.com").within(&w("**.example.com")));
    assert!(w("**.a.example.com").within(&w("**.example.com")));
    assert!(!w("**.example.com").within(&w("*.example.com")));
    assert!(!w("*.example.com").within(&w("example.com")));
    assert!(!w("example.com").within(&w("**.example.com")));
    assert!(!w("*.example.org").within(&w("**.example.com")));
}
