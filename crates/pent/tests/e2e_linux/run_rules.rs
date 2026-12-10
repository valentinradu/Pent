//! `pent run` and its rule file: without rules, a run has only the base,
//! and the rules of a key give exactly their accesses.

use std::fs;
use std::path::Path;

use crate::common::e2e::{stderr, stdout, BoxError, TestEnv, TestResult};
use crate::support::{assert_all_rules_apply, ready};

// ── pent run and its rule file ───────────────────────────────────────────

/// Without a rule file, `pent run` runs the program with only the base:
/// the workspace is read-write, and the home directory stays hidden.
/// An allow rule in the rule file gives its path. A rule file that is
/// not valid stops the run before the program starts, and the message
/// names the file.
#[test]
fn run_without_rules_has_only_the_base() -> TestResult {
    if !ready("run_without_rules_has_only_the_base", &["sh", "cat"]) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let foorc = env.write_home(".foorc", "foo\n")?;
    let foorc = foorc.to_str().ok_or("the path is not UTF-8")?;
    let marker = env.ws.join("ran");
    let script = format!("touch ran; cat '{foorc}' 2>/dev/null || echo HIDDEN");
    let run = || env.pent(&["run", "-w", "--key", "m", "--", "sh", "-c", &script]);

    let out = run()?;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "HIDDEN\n", "{}", stderr(&out));
    assert!(marker.exists(), "the workspace is not writable");
    fs::remove_file(&marker)?;

    env.install_rules("m", &[&format!("read {foorc}")])?;
    let out = run()?;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "foo\n", "{}", stderr(&out));
    assert_all_rules_apply("m", &stderr(&out));
    fs::remove_file(&marker)?;

    let rules_path = env.rules_path("m");
    fs::write(&rules_path, "version = 1\n[[rule]]\nkind = \"nothing\"\n")?;
    let out = run()?;
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains(&rules_path.display().to_string()), "{err}");
    assert!(!marker.exists(), "the program must not start");
    Ok(())
}

// ── watch, and the rules of a run ────────────────────────────────────────

/// The rules of a key allow exactly their accesses: other paths in the
/// home directory stay hidden, and writes to them never reach the real
/// home directory.
#[test]
fn run_rules_give_exactly_their_accesses() -> TestResult {
    if !ready("run_rules_give_exactly_their_accesses", &["sh"]) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let foorc = env.write_home(".foorc", "foo\n")?;
    let settings = env.write_home(".config/app/settings.toml", "a = 1\n")?;
    env.write_home(".config/app/other.toml", "other\n")?;
    env.write_home(".local/share/data/x", "x\n")?;
    env.write_home(".local/share/data/y", "y\n")?;
    env.write_home(".local/share/other/file", "other\n")?;
    env.write_home(".secret", "secret\n")?;
    env.write_home(".cache/tool/sub/c1", "c\n")?;
    let utf8 = |p: &Path| -> Result<String, BoxError> {
        Ok(p.to_str().ok_or("the path is not UTF-8")?.to_string())
    };
    env.install_rules(
        "t",
        &[
            &format!("read {}", utf8(&foorc)?),
            &format!("write {}", utf8(&settings)?),
            &format!("write {}/**", utf8(&env.home_path(".local/share/data"))?),
            &format!("write {}/**", utf8(&env.home_path(".cache/tool"))?),
        ],
    )?;

    let out = env.pent(&[
        "run",
        "-w",
        "--key",
        "t",
        "--",
        "sh",
        "-c",
        "cat ~/.foorc; \
             echo 'c = 3' >> ~/.config/app/settings.toml && echo SETTINGS_OK; \
             echo x3 > ~/.local/share/data/x && echo DATA_OK; \
             echo n > ~/.local/share/data/new && echo DATA_NEW_OK; \
             echo c2 > ~/.cache/tool/c2 && echo CACHE_OK; \
             cat ~/.config/app/other.toml 2>/dev/null || echo SIBLING_HIDDEN; \
             cat ~/.local/share/other/file 2>/dev/null || echo OTHER_DIR_HIDDEN; \
             cat ~/.secret 2>/dev/null || echo SECRET_DENIED; \
             echo w 2>/dev/null > ~/.foorc; \
             echo leak 2>/dev/null > ~/.config/app/leak.toml; \
             echo leak 2>/dev/null > ~/.leak; \
             echo leak 2>/dev/null > ~/.local/share/leak; \
             echo DONE",
    ])?;
    let text = stdout(&out);
    let expected = [
        "foo",
        "SETTINGS_OK",
        "DATA_OK",
        "DATA_NEW_OK",
        "CACHE_OK",
        "SIBLING_HIDDEN",
        "OTHER_DIR_HIDDEN",
        "SECRET_DENIED",
        "DONE",
    ];
    assert_eq!(
        text.lines().collect::<Vec<_>>(),
        expected,
        "stderr: {}",
        stderr(&out)
    );
    assert_all_rules_apply("t", &stderr(&out));

    // The allowed writes reach the real home directory.
    assert_eq!(fs::read_to_string(&settings)?, "a = 1\nc = 3\n");
    assert_eq!(
        fs::read_to_string(env.home_path(".local/share/data/x"))?,
        "x3\n"
    );
    assert!(env.home_path(".local/share/data/new").exists());
    assert!(env.home_path(".cache/tool/c2").exists());
    // The other paths do not change. A write to them can work in the
    // overlay of the home directory, but pent discards it.
    assert_eq!(fs::read_to_string(&foorc)?, "foo\n");
    assert_eq!(
        fs::read_to_string(env.home_path(".config/app/other.toml"))?,
        "other\n"
    );
    for leak in [".config/app/leak.toml", ".leak", ".local/share/leak"] {
        assert!(
            !env.home_path(leak).exists(),
            "~/{leak} reached the real home directory"
        );
    }
    Ok(())
}
