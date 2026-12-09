
use super::*;

#[test]
fn dirs_use_xdg_variables_and_defaults() {
    let home = Some(PathBuf::from("/home/u"));
    let d = PentDirs::from_vars(None, None, home.clone()).unwrap();
    assert_eq!(d.config, PathBuf::from("/home/u/.config/pent"));
    assert_eq!(d.state, PathBuf::from("/home/u/.local/state/pent"));
    assert_eq!(
        d.global_config(),
        PathBuf::from("/home/u/.config/pent/pent.toml")
    );

    let d = PentDirs::from_vars(Some("/c".into()), Some("/s".into()), home.clone()).unwrap();
    assert_eq!(d.config, PathBuf::from("/c/pent"));
    assert_eq!(d.state, PathBuf::from("/s/pent"));

    // A relative or empty value is ignored.
    let d = PentDirs::from_vars(Some("rel".into()), Some("".into()), home).unwrap();
    assert_eq!(d.config, PathBuf::from("/home/u/.config/pent"));
    assert_eq!(d.state, PathBuf::from("/home/u/.local/state/pent"));

    assert!(PentDirs::from_vars(None, Some("/s".into()), None).is_none());
    assert!(PentDirs::from_vars(Some("/c".into()), Some("/s".into()), None).is_some());
}

/// The one list of the directories of pent: the runtime directory, and
/// the config and the state directory when they are known.
#[test]
fn the_list_of_pent_dirs_holds_the_runtime_config_and_state() {
    let runtime = crate::RuntimeDir::from_var(Some("/run/user/1000".into()), 1000);
    let d = PentDirs::from_vars(Some("/c".into()), Some("/s".into()), None).unwrap();
    assert_eq!(
        PentDirs::all_of(Some(&d), &runtime),
        [
            runtime.path().to_path_buf(),
            PathBuf::from("/c/pent"),
            PathBuf::from("/s/pent")
        ]
    );
    assert_eq!(
        PentDirs::all_of(None, &runtime),
        [runtime.path().to_path_buf()]
    );
}

/// Only a missing file gives no rules. Another I/O error is an error,
/// so a rule file that pent cannot read never looks absent.
#[test]
fn a_file_that_pent_cannot_read_is_an_error_and_not_an_absence() {
    let root = tempfile::tempdir().unwrap();
    let store = RuleStore::new(&PentDirs {
        config: root.path().join("config/pent"),
        state: root.path().join("state/pent"),
    });
    let key: RuleKey = "claude".parse().unwrap();
    assert!(store.load(&key).unwrap().rules.is_empty());
    // A directory at the path of the file: the read fails, and it is
    // not a missing file.
    std::fs::create_dir_all(store.path(&key)).unwrap();
    assert!(store.load(&key).is_err());
}

/// `from_env` reads the XDG variables of the process and falls back to
/// the home directory.
#[test]
fn from_env_uses_the_variables_of_the_process() {
    let expected = PentDirs::from_vars(
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("XDG_STATE_HOME"),
        dirs::home_dir(),
    );
    assert_eq!(PentDirs::from_env(), expected);
}
mod rules {
    use super::*;
    use pent_rules::{Decision, PathWidth, Rule, RulePath, Source, Target};
    use std::os::unix::fs::PermissionsExt as _;
    use std::time::{Duration, SystemTime};

    fn rules_fixture() -> (tempfile::TempDir, RuleStore) {
        let root = tempfile::tempdir().unwrap();
        let store = RuleStore::new(&PentDirs {
            config: root.path().join("config/pent"),
            state: root.path().join("state/pent"),
        });
        (root, store)
    }

    fn key(s: &str) -> RuleKey {
        s.parse().unwrap()
    }

    fn profiles_fixture() -> (tempfile::TempDir, RuleStore, RuleStore) {
        let root = tempfile::tempdir().unwrap();
        let dirs = PentDirs {
            config: root.path().join("config/pent"),
            state: root.path().join("state/pent"),
        };
        (root, RuleStore::new(&dirs), RuleStore::profiles(&dirs))
    }

    /// A profile is a rule file in its own directory: it never shows
    /// as a key, and the file of the links is never a profile.
    #[test]
    fn a_profile_is_a_rule_file_apart_from_the_keys() {
        let (_root, keys, profiles) = profiles_fixture();
        let mut set = sample("cargo");
        set.key = key("rust-build");
        profiles.save(&set).unwrap();
        profiles
            .update_links(|l| l.add(&key("cargo"), &key("rust-build")))
            .unwrap();
        assert_eq!(profiles.keys().unwrap(), [key("rust-build")]);
        assert!(keys.keys().unwrap().is_empty());
        assert_eq!(profiles.load(&key("rust-build")).unwrap().rules, set.rules);
        assert!(profiles
            .links_path()
            .ends_with("state/pent/profiles/.uses.toml"));
    }

    #[test]
    fn the_links_survive_the_file_and_keep_their_order() {
        let (_root, _keys, profiles) = profiles_fixture();
        assert_eq!(profiles.links().unwrap(), ProfileLinks::default());
        let added = profiles
            .update_links(|l| {
                [
                    l.add(&key("cargo"), &key("rust")),
                    l.add(&key("cargo"), &key("c-tools")),
                    l.add(&key("cargo"), &key("rust")),
                    l.add(&key("make"), &key("c-tools")),
                ]
            })
            .unwrap();
        assert_eq!(added, [true, true, false, true]);
        let links = profiles.links().unwrap();
        assert_eq!(links.of(&key("cargo")), [key("rust"), key("c-tools")]);
        assert_eq!(links.users(&key("c-tools")), [key("cargo"), key("make")]);
        assert!(links.of(&key("npm")).is_empty());
        let gone = profiles
            .update_links(|l| l.remove_profile(&key("c-tools")))
            .unwrap();
        assert_eq!(gone, 2);
        let links = profiles.links().unwrap();
        assert_eq!(links.of(&key("cargo")), [key("rust")]);
        assert!(links.of(&key("make")).is_empty());
        let text = std::fs::read_to_string(profiles.links_path()).unwrap();
        assert!(!text.contains("make"), "an empty list goes: {text}");
        let mode = std::fs::metadata(profiles.links_path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_bad_file_of_links_is_an_error() {
        let (_root, _keys, profiles) = profiles_fixture();
        std::fs::create_dir_all(profiles.links_path().parent().unwrap()).unwrap();
        for text in [
            "version = 2\n",
            "version = 1\nother = 1\n",
            "version = 1\n[uses]\n\"../x\" = [\"rust\"]\n",
            "version = 1\n[uses]\ncargo = [\"a/b\"]\n",
        ] {
            std::fs::write(profiles.links_path(), text).unwrap();
            assert!(
                matches!(profiles.links(), Err(StoreError::Links { .. })),
                "{text}"
            );
            // pent does not write over a file that it cannot read.
            assert!(profiles
                .update_links(|l| l.add(&key("a"), &key("b")))
                .is_err());
            assert_eq!(
                std::fs::read_to_string(profiles.links_path()).unwrap(),
                text
            );
        }
    }

    #[test]
    fn forget_keeps_the_other_rules_and_removes_an_empty_file() {
        let (_root, store) = rules_fixture();
        let set = sample("cargo");
        assert!(set.rules.len() >= 2);
        store.save(&set).unwrap();
        let first = set.rules[0].target.clone();
        let one = ForgetRules::Rule {
            target: &first,
            workspace: None,
        };
        assert_eq!(store.forget(&key("cargo"), one).unwrap(), 1);
        let left = store.load(&key("cargo")).unwrap();
        assert_eq!(left.rules.len(), set.rules.len() - 1);
        assert!(left.rules.iter().all(|r| r.target != first));
        // The same target again: nothing goes, and the file stays.
        assert_eq!(store.forget(&key("cargo"), one).unwrap(), 0);
        assert!(store.path(&key("cargo")).exists());
        // Each rule: the file goes too.
        assert_eq!(
            store.forget(&key("cargo"), ForgetRules::All).unwrap(),
            set.rules.len() - 1
        );
        assert!(!store.path(&key("cargo")).exists());
        assert!(store.keys().unwrap().is_empty());
        // A key with no file gets no file.
        assert_eq!(store.forget(&key("node"), ForgetRules::All).unwrap(), 0);
        assert!(!store.path(&key("node")).exists());
    }

    /// A forget of one rule removes only the rules of its target in its
    /// workspace: the rule of the same target in another workspace, and
    /// the rule with no workspace, stay.
    #[test]
    fn forget_of_one_rule_keeps_the_other_workspaces() {
        let (_root, store) = rules_fixture();
        let mut set = sample("cargo");
        let base = set.rules[0].clone();
        let app = RulePath::new("/srv/app").unwrap();
        let other = RulePath::new("/srv/other").unwrap();
        let mut in_app = base.clone();
        in_app.workspace = Some(app.clone());
        let mut in_other = base.clone();
        in_other.workspace = Some(other.clone());
        set.rules = vec![base.clone(), in_app.clone(), in_other.clone()];
        store.save(&set).unwrap();
        let forget_app = ForgetRules::Rule {
            target: &base.target,
            workspace: Some(&app),
        };
        assert_eq!(store.forget(&key("cargo"), forget_app).unwrap(), 1);
        assert_eq!(
            store.load(&key("cargo")).unwrap().rules,
            [base.clone(), in_other.clone()]
        );
        let forget_none = ForgetRules::Rule {
            target: &base.target,
            workspace: None,
        };
        assert_eq!(store.forget(&key("cargo"), forget_none).unwrap(), 1);
        assert_eq!(store.load(&key("cargo")).unwrap().rules, [in_other]);
    }

    fn sample(k: &str) -> RuleSet {
        let mut set = RuleSet::new(key(k));
        set.rules.push(Rule {
            target: Target::File {
                kind: pent_rules::FileKind::Read,
                width: PathWidth::Subtree(RulePath::new("/home/u/.cargo").unwrap()),
            },
            decision: Decision::Allow,
            source: Source::Human,
            created: SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_348_800),
            workspace: None,
        });
        set.rules.push(Rule {
            target: Target::Domain("*.npmjs.org".parse().unwrap()),
            decision: Decision::Deny,
            source: Source::Model,
            created: SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_348_801),
            workspace: None,
        });
        set
    }

    #[test]
    fn the_rules_survive_a_round_trip_in_a_private_file() {
        let (_root, store) = rules_fixture();
        let set = sample("claude");
        let path = store.save(&set).unwrap();
        assert!(path.ends_with("state/pent/rules/claude.toml"), "{path:?}");
        assert_eq!(store.load(&key("claude")).unwrap(), set);

        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);

        // A second save replaces the file and leaves no temporary file.
        // The lock files stay, with the mode 0600.
        store.save(&sample("claude")).unwrap();
        store.save(&sample("cargo")).unwrap();
        let mut names: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [".cargo.lock", ".claude.lock", "cargo.toml", "claude.toml"]
        );
        assert_eq!(mode(&path.with_file_name(".claude.lock")), 0o600);
        assert_eq!(store.keys().unwrap(), vec![key("cargo"), key("claude")]);
    }

    #[test]
    fn a_missing_file_gives_no_rules_and_remove_reports_it() {
        let (_root, store) = rules_fixture();
        assert_eq!(
            store.load(&key("claude")).unwrap(),
            RuleSet::new(key("claude"))
        );
        assert!(store.keys().unwrap().is_empty());
        assert!(!store.remove(&key("claude")).unwrap());
        store.save(&sample("claude")).unwrap();
        assert!(store.remove(&key("claude")).unwrap());
        assert!(store.keys().unwrap().is_empty());
    }

    #[test]
    fn a_hand_edit_is_read_at_the_next_load() {
        let (_root, store) = rules_fixture();
        let path = store.save(&sample("claude")).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let edited = text.replace("decision = \"deny\"", "decision = \"allow\"")
            + "\n# a note of the user\n[[rule]]\nkind = \"localhost\"\nport = 5432\n\
                   decision = \"allow\"\nsource = \"human\"\ncreated = 2026-11-22T13:00:00+01:00\n";
        std::fs::write(&path, edited).unwrap();
        let set = store.load(&key("claude")).unwrap();
        assert_eq!(set.rules.len(), 3);
        assert!(set.rules.iter().all(|r| r.decision == Decision::Allow));
    }

    #[test]
    fn a_bad_file_is_an_error_that_names_the_file_and_the_field() {
        let (_root, store) = rules_fixture();
        let path = store.save(&sample("claude")).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            text.replace("source = \"human\"", "colour = \"red\""),
        )
        .unwrap();
        let err = store.load(&key("claude")).unwrap_err();
        assert!(matches!(err, StoreError::Rules { .. }), "{err:?}");
        let message = err.to_string();
        assert!(message.contains("claude.toml"), "{message}");
        assert!(message.contains("colour"), "{message}");

        std::fs::write(&path, [0xff, 0xfe]).unwrap();
        assert!(matches!(
            store.load(&key("claude")),
            Err(StoreError::NotUtf8 { .. })
        ));
    }

    #[test]
    fn a_symbolic_link_at_the_path_is_not_followed() {
        let (root, store) = rules_fixture();
        let path = store.save(&sample("claude")).unwrap();
        let target = root.path().join("elsewhere.toml");
        std::fs::write(&target, sample("claude").to_toml().unwrap()).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();

        // The load and the update refuse the link, also when the target
        // is valid, and the target does not change.
        let before = std::fs::read(&target).unwrap();
        assert!(matches!(
            store.load(&key("claude")),
            Err(StoreError::NotRegular { .. })
        ));
        assert!(matches!(
            store.save(&RuleSet::new(key("claude"))),
            Err(StoreError::NotRegular { .. })
        ));
        assert_eq!(std::fs::read(&target).unwrap(), before);
    }

    #[test]
    fn a_link_that_appears_during_an_update_is_replaced() {
        let (root, store) = rules_fixture();
        let path = store.save(&sample("claude")).unwrap();
        let target = root.path().join("elsewhere.toml");
        std::fs::write(&target, "keep").unwrap();

        // The change runs between the read and the write. It puts a link
        // at the path, as a race would.
        store
            .update(&key("claude"), |set| {
                set.rules.pop();
                std::fs::remove_file(&path).unwrap();
                std::os::unix::fs::symlink(&target, &path).unwrap();
            })
            .unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        assert!(std::fs::symlink_metadata(&path).unwrap().is_file());
        assert_eq!(store.load(&key("claude")).unwrap().rules.len(), 1);
    }

    #[test]
    fn a_directory_or_a_fifo_at_the_path_is_refused_at_once() {
        let (_root, store) = rules_fixture();
        let path = store.path(&key("claude"));
        std::fs::create_dir_all(&path).unwrap();
        assert!(matches!(
            store.load(&key("claude")),
            Err(StoreError::NotRegular { .. })
        ));

        // A blocking open of a FIFO waits for a writer forever. The load
        // must return at once.
        let fifo = store.path(&key("fifo"));
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `c_path` is a valid C string that lives for the call.
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo: {}", std::io::Error::last_os_error());
        assert!(matches!(
            store.load(&key("fifo")),
            Err(StoreError::NotRegular { .. })
        ));
        assert_eq!(store.keys().unwrap(), vec![]);
    }

    #[test]
    fn a_file_above_the_limit_is_refused() {
        let (_root, store) = rules_fixture();
        let path = store.save(&sample("claude")).unwrap();
        let mut text = std::fs::read_to_string(&path).unwrap();
        let len = usize::try_from(MAX_RULES_LEN).unwrap();
        text.push_str(&"#".repeat(len));
        std::fs::write(&path, text).unwrap();
        assert!(matches!(
            store.load(&key("claude")),
            Err(StoreError::TooLarge { .. })
        ));
    }

    #[test]
    fn a_save_keeps_the_comments_of_the_user() {
        let (_root, store) = rules_fixture();
        let path = store.save(&sample("claude")).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let edited = text.replacen("[[rule]]", "# why I allow cargo\n[[rule]]", 1) + "# the end\n";
        std::fs::write(&path, &edited).unwrap();

        // Forget the domain rule.
        store
            .update(&key("claude"), |set| {
                set.rules.retain(|r| !matches!(r.target, Target::Domain(_)));
            })
            .unwrap();
        let after = std::fs::read_to_string(&path).unwrap();
        assert!(after.contains("# why I allow cargo"), "{after}");
        assert!(after.contains("# the end"), "{after}");
        assert!(!after.contains("npmjs"), "{after}");
        assert!(after.starts_with("# The rules of pent"), "{after}");
    }

    #[test]
    fn an_update_sees_an_edit_that_came_after_a_load() {
        let (_root, store) = rules_fixture();
        let path = store.save(&sample("claude")).unwrap();
        let loaded = store.load(&key("claude")).unwrap();
        assert_eq!(loaded.rules.len(), 2);

        // The user adds a rule after the load.
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.push_str(
            "\n[[rule]]\nkind = \"localhost\"\nport = 5432\ndecision = \"allow\"\n\
                 source = \"human\"\ncreated = 2026-11-22T13:00:00Z\n",
        );
        std::fs::write(&path, text).unwrap();

        let count = store
            .update(&key("claude"), |set| {
                set.rules.push(sample("x").rules.remove(0));
                set.rules.len()
            })
            .unwrap();
        assert_eq!(count, 4);
        assert_eq!(store.load(&key("claude")).unwrap().rules.len(), 4);
    }

    #[test]
    fn parallel_updates_lose_no_rule() {
        let (_root, store) = rules_fixture();
        let threads: Vec<_> = (1..=16_u16)
            .map(|port| {
                let store = store.clone();
                std::thread::spawn(move || {
                    store
                        .update(&key("claude"), |set| {
                            set.rules.push(Rule {
                                target: Target::Localhost(std::num::NonZeroU16::new(port).unwrap()),
                                decision: Decision::Allow,
                                source: Source::Human,
                                created: SystemTime::UNIX_EPOCH,
                                workspace: None,
                            });
                        })
                        .unwrap();
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(store.load(&key("claude")).unwrap().rules.len(), 16);
    }

    #[test]
    fn a_file_with_a_name_that_is_not_a_key_or_not_a_file_is_skipped() {
        let (root, store) = rules_fixture();
        let path = store.save(&sample("claude")).unwrap();
        let dir = path.parent().unwrap();
        std::fs::write(dir.join(".hidden.toml"), "").unwrap();
        std::fs::write(dir.join("notes.txt"), "").unwrap();
        std::fs::create_dir(dir.join("adir.toml")).unwrap();
        let target = root.path().join("t.toml");
        std::fs::write(&target, sample("linked").to_toml().unwrap()).unwrap();
        std::os::unix::fs::symlink(&target, dir.join("linked.toml")).unwrap();
        assert_eq!(store.keys().unwrap(), vec![key("claude")]);
    }
}
