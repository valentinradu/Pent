
use std::time::{Duration, SystemTime};

use pent_rules::{Decision, FileKind, PathWidth, RulePath, Source, Target};

use super::*;

#[test]
fn a_rule_shows_its_number_target_source_and_date() {
    let rule = Rule {
        target: Target::File {
            kind: FileKind::Read,
            width: PathWidth::Subtree(RulePath::new("/home/u/\u{1b}x").unwrap()),
        },
        decision: Decision::Allow,
        source: Source::Human,
        created: SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_348_800),
        workspace: None,
    };
    assert_eq!(
        rule_text(12, &rule),
        " 12  allow  read /home/u/\\u{1b}x/**  human  2026-11-22T12:00:00Z"
    );
    // A rule of a workspace names it, and a control character in it
    // shows as an escape.
    let mut here = rule;
    here.workspace = Some(RulePath::new("/srv/\u{1b}app").unwrap());
    assert_eq!(
        rule_text(3, &here),
        "  3  allow  read /home/u/\\u{1b}x/**  in /srv/\\u{1b}app  human  \
             2026-11-22T12:00:00Z"
    );
}

fn stores() -> (tempfile::TempDir, RuleStore, RuleStore) {
    let root = tempfile::tempdir().unwrap();
    let dirs = pent_settings::PentDirs {
        config: root.path().join("config"),
        state: root.path().join("state"),
    };
    (root, RuleStore::new(&dirs), RuleStore::profiles(&dirs))
}

fn rule(path: &str, decision: Decision) -> Rule {
    Rule {
        target: Target::File {
            kind: FileKind::Read,
            width: PathWidth::Subtree(RulePath::new(path).unwrap()),
        },
        decision,
        source: Source::Human,
        created: SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_348_800),
        workspace: None,
    }
}

fn key(name: &str) -> RuleKey {
    name.parse().unwrap()
}

/// A run gets the rules of its key, then the rules of each profile
/// that it uses, in the order of the links. A change of a profile
/// reaches the next run.
#[test]
fn a_run_adds_the_rules_of_its_profiles_after_its_own() {
    let (_root, keys, profiles) = stores();
    let own = rule("/home/u/src", Decision::Allow);
    keys.update(&key("cargo"), |s| s.rules.push(own.clone()))
        .unwrap();
    let reg = rule("/home/u/.cargo/registry", Decision::Allow);
    profiles
        .update(&key("rust"), |s| s.rules.push(reg.clone()))
        .unwrap();
    let ssh = rule("/home/u/.ssh", Decision::Deny);
    profiles
        .update(&key("safe"), |s| s.rules.push(ssh.clone()))
        .unwrap();
    profiles
        .update_links(|l| {
            l.add(&key("cargo"), &key("rust"));
            l.add(&key("cargo"), &key("safe"));
        })
        .unwrap();
    let (set, used) = run_rules(&keys, &profiles, &key("cargo"), None).unwrap();
    assert_eq!(set.key, key("cargo"));
    assert_eq!(set.rules, [own.clone(), reg.clone(), ssh.clone()]);
    assert_eq!(used, [(key("rust"), 1), (key("safe"), 1)]);
    // A key with no link gets only its own rules.
    let (set, used) = run_rules(&keys, &profiles, &key("make"), None).unwrap();
    assert!(set.rules.is_empty() && used.is_empty());
    // A change of the profile reaches the next run.
    let more = rule("/home/u/.rustup", Decision::Allow);
    profiles
        .update(&key("rust"), |s| s.rules.push(more.clone()))
        .unwrap();
    let (set, _) = run_rules(&keys, &profiles, &key("cargo"), None).unwrap();
    assert!(set.rules.contains(&more));
    // A rule of a workspace holds only in that workspace, also in a
    // profile.
    let app = RulePath::new("/srv/app").unwrap();
    let mut here = rule("/srv/app/target", Decision::Allow);
    here.workspace = Some(app.clone());
    profiles
        .update(&key("rust"), |s| s.rules.push(here.clone()))
        .unwrap();
    let (set, _) = run_rules(&keys, &profiles, &key("cargo"), Some(&app)).unwrap();
    assert!(set.rules.contains(&here));
    let other = RulePath::new("/srv/other").unwrap();
    let (set, _) = run_rules(&keys, &profiles, &key("cargo"), Some(&other)).unwrap();
    assert!(!set.rules.contains(&here) && set.rules.contains(&own));
    let (set, _) = run_rules(&keys, &profiles, &key("cargo"), None).unwrap();
    assert!(!set.rules.contains(&here));
    // A profile that pent cannot read stops the run.
    std::fs::write(profiles.path(&key("safe")), "not toml [").unwrap();
    assert!(run_rules(&keys, &profiles, &key("cargo"), None).is_err());
}

#[test]
fn save_copies_the_selected_rules_once() {
    let (_root, keys, profiles) = stores();
    let a = rule("/home/u/a", Decision::Allow);
    let b = rule("/home/u/b", Decision::Deny);
    keys.update(&key("cargo"), |s| s.rules.extend([a.clone(), b.clone()]))
        .unwrap();
    assert_eq!(
        save_profile(&keys, &profiles, &key("p"), &key("cargo"), &[2]).unwrap(),
        1
    );
    assert_eq!(
        profiles.load(&key("p")).unwrap().rules,
        std::slice::from_ref(&b)
    );
    // Each rule, without numbers; the rule that is there stays one time.
    assert_eq!(
        save_profile(&keys, &profiles, &key("p"), &key("cargo"), &[]).unwrap(),
        1
    );
    assert_eq!(profiles.load(&key("p")).unwrap().rules, [b, a]);
    // A number out of the list, and a key with no rules, are errors.
    assert!(save_profile(&keys, &profiles, &key("p"), &key("cargo"), &[3]).is_err());
    assert!(save_profile(&keys, &profiles, &key("p"), &key("npm"), &[]).is_err());
    // The source key keeps its rules.
    assert_eq!(keys.load(&key("cargo")).unwrap().rules.len(), 2);
}

/// A rule of a workspace is not the same rule as the rule of the same
/// target in another workspace or in each workspace: save copies each.
#[test]
fn save_copies_the_same_target_of_another_workspace() {
    let (_root, keys, profiles) = stores();
    let all = rule("/home/u/a", Decision::Allow);
    let mut here = all.clone();
    here.workspace = Some(RulePath::new("/srv/app").unwrap());
    keys.update(&key("cargo"), |s| {
        s.rules.extend([all.clone(), here.clone()])
    })
    .unwrap();
    assert_eq!(
        save_profile(&keys, &profiles, &key("p"), &key("cargo"), &[]).unwrap(),
        2
    );
    assert_eq!(profiles.load(&key("p")).unwrap().rules, [all, here]);
}

/// The request of `forget KEY N` carries the target and the workspace
/// of the rule N; `forget KEY` names each rule.
#[test]
fn a_forget_request_names_the_workspace_of_the_rule() {
    let (_root, keys, _profiles) = stores();
    let all = rule("/home/u/a", Decision::Allow);
    let app = RulePath::new("/srv/app").unwrap();
    let mut here = all.clone();
    here.workspace = Some(app.clone());
    keys.update(&key("cargo"), |s| {
        s.rules.extend([all.clone(), here.clone()])
    })
    .unwrap();
    let request = forget_request(&keys, &key("cargo"), Some(2)).unwrap();
    assert_eq!(request.target, Some(here.target.clone()));
    assert_eq!(request.workspace, Some(app));
    let request = forget_request(&keys, &key("cargo"), Some(1)).unwrap();
    assert_eq!(request.target, Some(all.target));
    assert_eq!(request.workspace, None);
    let request = forget_request(&keys, &key("cargo"), None).unwrap();
    assert_eq!((request.target, request.workspace), (None, None));
    assert!(forget_request(&keys, &key("cargo"), Some(3)).is_err());
    assert!(forget_request(&keys, &key("cargo"), Some(0)).is_err());
}

#[test]
fn the_count_has_the_right_form() {
    assert_eq!(count_text(0), "0 rules");
    assert_eq!(count_text(1), "1 rule");
    assert_eq!(count_text(2), "2 rules");
}
