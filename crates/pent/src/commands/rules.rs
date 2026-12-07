//! `pent rules list`, `pent rules show KEY`, `pent rules forget KEY
//! [RULE]`, and `pent rules profile` (`PLAN.md`, step 8.3).
//!
//! A profile is a named set of rules in its own store. A key uses a profile
//! through a link, and each run of the key adds the rules of its profiles to
//! its own rules ([`run_rules`]). The commands of the user are the only
//! writers of the profiles and of the links; pentd never writes them, so
//! pentd stays the only writer of the rules of each key.
//!
//! `list` and `show` read the rule files. `forget` goes through pentd, the
//! only writer of the rules. The CLI finds the target of the rule number in
//! the file, and pentd removes each rule with that target and the same
//! workspace. Thus a change of the file between `show` and `forget` cannot
//! remove another rule: the worst case is a rule that is gone already. A
//! rule of the same target in another workspace stays.

use pent_rules::{
    format_date, safe, Forget, Forgotten, Message, Rejected, Rule, RuleKey, RulePath, RuleSet,
};
use pent_settings::{RuleStore, RuntimeDir};

use crate::cli::{RuleProfileSubcommand, RulesArgs, RulesSubcommand};
use crate::daemon::call::Call;
use crate::daemon::DaemonError;
use crate::error::CliError;
use crate::ui;

/// `pent rules`.
pub(crate) async fn rules(args: &RulesArgs) -> Result<(), CliError> {
    let store = RuleStore::open_default()?;
    match &args.subcommand {
        RulesSubcommand::List => list(&store),
        RulesSubcommand::Show { key } => show(&store, &RuleStore::open_profiles()?, &key.parse()?),
        RulesSubcommand::Forget { key, rule } => forget(&store, &key.parse()?, *rule).await,
        RulesSubcommand::Profile(args) => {
            profile(&store, &RuleStore::open_profiles()?, &args.subcommand)
        }
    }
}

/// `pent rules profile`.
fn profile(
    keys: &RuleStore,
    profiles: &RuleStore,
    command: &RuleProfileSubcommand,
) -> Result<(), CliError> {
    match command {
        RuleProfileSubcommand::List => {
            let names = profiles.keys()?;
            if names.is_empty() {
                ui::status("profiles", "none");
            }
            let links = profiles.links()?;
            for name in names {
                let rules = profiles.load(&name)?.rules.len();
                let users: Vec<String> =
                    links.users(&name).iter().map(ToString::to_string).collect();
                let users = if users.is_empty() {
                    "used by no key".to_string()
                } else {
                    format!("used by {}", users.join(", "))
                };
                println!("{:<24} {}, {users}", name.as_str(), count_text(rules));
            }
            Ok(())
        }
        RuleProfileSubcommand::Show { name } => {
            let name: RuleKey = name.parse()?;
            let set = profiles.load(&name)?;
            ui::status("profile", profiles.path(&name).display());
            print_rules(&set);
            Ok(())
        }
        RuleProfileSubcommand::Save { name, from, rules } => {
            let added = save_profile(keys, profiles, &name.parse()?, &from.parse()?, rules)?;
            ui::ok(format!("{name}: {} added", count_text(added)));
            Ok(())
        }
        RuleProfileSubcommand::Use { name, key } => {
            let (name, key): (RuleKey, RuleKey) = (name.parse()?, key.parse()?);
            if !profiles.path(&name).exists() {
                return Err(CliError::Other(format!(
                    "no profile {name}; see `pent rules profile list`"
                )));
            }
            if profiles.update_links(|l| l.add(&key, &name))? {
                ui::ok(format!("{key} uses {name}"));
            } else {
                ui::warn(format!("{key} uses {name} already"));
            }
            Ok(())
        }
        RuleProfileSubcommand::Unuse { name, key } => {
            let (name, key): (RuleKey, RuleKey) = (name.parse()?, key.parse()?);
            if profiles.update_links(|l| l.remove(&key, &name))? {
                ui::ok(format!("{key} does not use {name} now"));
            } else {
                ui::warn(format!("{key} does not use {name}"));
            }
            Ok(())
        }
        RuleProfileSubcommand::Delete { name } => {
            let name: RuleKey = name.parse()?;
            // The links go first: a run never finds a link to a profile
            // that is half gone.
            let users = profiles.update_links(|l| l.remove_profile(&name))?;
            if profiles.remove(&name)? {
                let users = match users {
                    0 => "no key used it".to_string(),
                    1 => "1 key used it".to_string(),
                    n => format!("{n} keys used it"),
                };
                ui::ok(format!("deleted {name}; {users}"));
            } else {
                ui::warn(format!("no profile {name}"));
            }
            Ok(())
        }
    }
}

/// Copy the rules `numbers` of `from` (each rule for no number) into the
/// profile `name`. A rule that the profile has already (the same target,
/// decision and workspace) is not copied again. Returns the number of new rules.
fn save_profile(
    keys: &RuleStore,
    profiles: &RuleStore,
    name: &RuleKey,
    from: &RuleKey,
    numbers: &[usize],
) -> Result<usize, CliError> {
    let source = keys.load(from)?;
    let picked: Vec<Rule> = if numbers.is_empty() {
        source.rules
    } else {
        numbers
            .iter()
            .map(|n| {
                n.checked_sub(1)
                    .and_then(|i| source.rules.get(i))
                    .cloned()
                    .ok_or_else(|| {
                        CliError::Other(format!(
                            "{from} has no rule {n}; see `pent rules show {from}`"
                        ))
                    })
            })
            .collect::<Result<_, _>>()?
    };
    if picked.is_empty() {
        return Err(CliError::Other(format!("{from} has no rules to save")));
    }
    Ok(profiles.update(name, |set| {
        let mut added = 0_usize;
        for rule in picked {
            let known = set.rules.iter().any(|r| {
                r.target == rule.target
                    && r.decision == rule.decision
                    && r.workspace == rule.workspace
            });
            if !known {
                set.rules.push(rule);
                added = added.saturating_add(1);
            }
        }
        added
    })?)
}

/// List each key with the number of its rules. A file that pent cannot
/// read shows its error, and the list goes on.
fn list(store: &RuleStore) -> Result<(), CliError> {
    let keys = store.keys()?;
    if keys.is_empty() {
        ui::status("rules", "none");
        return Ok(());
    }
    for key in keys {
        match store.load(&key) {
            Ok(set) => println!("{:<24} {}", key.as_str(), count_text(set.rules.len())),
            Err(e) => println!(
                "{:<24} {}",
                key.as_str(),
                safe(&format!("cannot read: {e}"))
            ),
        }
    }
    Ok(())
}

/// The rules of `key` for a run in the workspace `workspace`: its own
/// rules, then the rules of each profile that it uses (`PLAN.md`, step
/// 8.3), in the order of the links, each only when it holds in the
/// workspace (`Rule::holds_in`, step 8.4). Also each profile with the
/// number of its rules, for the status. A profile with no file adds
/// nothing.
///
/// # Errors
/// Returns the error of a rule file, of a profile or of the file of the
/// links that pent cannot read: a run does not start with rules that pent
/// cannot read.
pub(crate) fn run_rules(
    keys: &RuleStore,
    profiles: &RuleStore,
    key: &RuleKey,
    workspace: Option<&RulePath>,
) -> Result<(RuleSet, Vec<(RuleKey, usize)>), CliError> {
    let mut rules = keys.load(key)?;
    rules.rules.retain(|r| r.holds_in(workspace));
    let mut used = Vec::new();
    for profile in profiles.links()?.of(key) {
        let mut set = profiles.load(profile)?;
        set.rules.retain(|r| r.holds_in(workspace));
        used.push((profile.clone(), set.rules.len()));
        rules.rules.extend(set.rules);
    }
    Ok((rules, used))
}

/// `1 rule` or `N rules`.
pub(crate) fn count_text(count: usize) -> String {
    if count == 1 {
        "1 rule".to_string()
    } else {
        format!("{count} rules")
    }
}

/// Show the rules of `key` with their numbers, from 1.
fn show(store: &RuleStore, profiles: &RuleStore, key: &RuleKey) -> Result<(), CliError> {
    let set = store.load(key)?;
    ui::status("rules", store.path(key).display());
    for profile in profiles.links()?.of(key) {
        let count = profiles.load(profile)?.rules.len();
        ui::status("profile", format!("{profile}: {}", count_text(count)));
    }
    print_rules(&set);
    Ok(())
}

/// Print the rules of `set` with their numbers, from 1.
fn print_rules(set: &RuleSet) {
    if set.rules.is_empty() {
        ui::status("rules", "none");
    }
    for (i, rule) in set.rules.iter().enumerate() {
        println!("{}", rule_text(i.saturating_add(1), rule));
    }
}

/// The text of one rule: `  1  allow  read /x/**  human  2026-11-22T12:00:00Z`.
/// A rule of a workspace names it after the target:
/// `  1  allow  read /x/**  in /srv/app  human  2026-11-22T12:00:00Z`.
pub(crate) fn rule_text(number: usize, rule: &Rule) -> String {
    let workspace = rule.workspace.as_ref().map_or_else(String::new, |w| {
        format!("  in {}", safe(&w.as_path().display().to_string()))
    });
    format!(
        "{number:>3}  {:<5}  {}{workspace}  {}  {}",
        rule.decision.name(),
        safe(&rule.target.to_string()),
        rule.source.name(),
        format_date(rule.created).unwrap_or_else(|| "?".to_string()),
    )
}

/// Ask pentd to forget the rule number `rule` of `key`, or each rule of
/// `key`.
async fn forget(store: &RuleStore, key: &RuleKey, rule: Option<usize>) -> Result<(), CliError> {
    let request = forget_request(store, key, rule)?;
    let target = request.target.clone();
    let request = Message::Forget(request);
    let mut call = Call::send(&RuntimeDir::from_env(), &request).await?;
    loop {
        match call.next().await? {
            Message::Forgotten(Forgotten { count, .. }) => {
                let what =
                    target.map_or_else(String::new, |t| format!(": {}", safe(&t.to_string())));
                if count == 0 {
                    ui::warn(format!("{key} has no such rule now{what}"));
                } else {
                    let count = usize::try_from(count).unwrap_or(usize::MAX);
                    ui::ok(format!("forgot {} of {key}{what}", count_text(count)));
                }
                return Ok(());
            }
            Message::Rejected(Rejected { reason, .. }) => {
                return Err(DaemonError::Rejected(reason).into())
            }
            _ => {}
        }
    }
}

/// The request that forgets the rule number `rule` of `key` (from 1): its
/// target in its workspace. With no number, the message forgets each rule of
/// `key`.
///
/// # Errors
/// Returns an error when pent cannot read the rules of `key`, or when `key`
/// has no rule with this number.
fn forget_request(
    store: &RuleStore,
    key: &RuleKey,
    rule: Option<usize>,
) -> Result<Forget, CliError> {
    let (target, workspace) = match rule {
        None => (None, None),
        Some(number) => {
            let set = store.load(key)?;
            let Some(found) = number.checked_sub(1).and_then(|i| set.rules.get(i)) else {
                return Err(CliError::Other(format!(
                    "{key} has no rule {number}; see `pent rules show {key}`"
                )));
            };
            (Some(found.target.clone()), found.workspace.clone())
        }
    };
    Ok(Forget {
        key: key.clone(),
        target,
        workspace,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests {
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
}
