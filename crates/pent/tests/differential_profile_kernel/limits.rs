//! The limits of a rule: a rule on the home directory, an exact rule on a
//! directory, and a deny rule inside an allow rule.

use std::path::Path;

use crate::common::e2e::{BoxError, TestEnv, TestResult};
use crate::differential::{Access, Verdict, MARKER, RAN};
use crate::rules::{path_text, HELD_BACK};
use crate::run::{probe, ready};

/// Run the read probe on `path` with the rules `targets`. Return the
/// verdict of the kernel and the output.
fn read_with(
    env: &TestEnv,
    targets: &[String],
    path: &Path,
) -> Result<(Verdict, String), BoxError> {
    let run = probe(env, targets, Access::Read, path)?;
    assert!(
        run.output.contains(RAN),
        "the child did not run:\n{}",
        run.output
    );
    Ok((run.verdict, run.output))
}

/// A rule on the whole home directory covers the files of pent and
/// the credentials. The chain of deciders applies it in the FUSE area of
/// the home directory: it gives a normal file, with no warning, and it
/// does not give a credential inside it, which only an exact rule
/// gives.
#[test]
fn a_rule_on_the_whole_home_directory_gives_no_sensitive_file() -> TestResult {
    let test = "fs_rule_on_the_home_directory";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    // A question without pentd gets the refusal at once (RN-8).
    env.block_pentd()?;
    let file = env.home.join("data/one.txt");
    std::fs::create_dir_all(env.home.join("data"))?;
    std::fs::write(&file, format!("{MARKER}\n"))?;
    let key = env.home.join(".ssh/id_test");
    std::fs::create_dir_all(env.home.join(".ssh"))?;
    std::fs::write(&key, format!("{MARKER}\n"))?;
    let home = format!("read {}/**", path_text(&env.home)?);
    let (got, output) = read_with(&env, std::slice::from_ref(&home), &file)?;
    assert!(
        !output.contains(HELD_BACK),
        "the chain applies the rule, but pent said that it does not:\n{output}"
    );
    assert_eq!(
        got,
        Verdict::Allow,
        "the rule did not give the file:\n{output}"
    );
    let (got, output) = read_with(&env, &[home], &key)?;
    assert_eq!(
        got,
        Verdict::Deny,
        "a rule on the home directory gave a credential:\n{output}"
    );
    Ok(())
}

/// An exact rule on a path that is a directory gives nothing: Landlock
/// would give the whole tree, and the rule names one path. The kernel
/// must not give a child of the directory.
#[test]
fn an_exact_rule_on_a_directory_gives_no_child() -> TestResult {
    let test = "fs_exact_rule_on_a_directory";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    // A socket with no rule would ask a question; without pentd it
    // gets the refusal at once (RN-8).
    env.block_pentd()?;
    let dir = env.home.join("data");
    let file = dir.join("one.txt");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(&file, format!("{MARKER}\n"))?;
    // The positive control: the subtree rule on the same directory
    // gives the child.
    let subtree = format!("read {}/**", path_text(&dir)?);
    let (got, output) = read_with(&env, &[subtree], &file)?;
    assert_eq!(
        got,
        Verdict::Allow,
        "the positive control failed:\n{output}"
    );
    let exact = format!("read {}", path_text(&dir)?);
    let (got, output) = read_with(&env, &[exact], &file)?;
    // The chain applies the exact rule in the FUSE area
    // of the home directory, so pent gives no warning.
    assert!(
        !output.contains(HELD_BACK),
        "the chain applies the rule, but pent said that it does not:\n{output}"
    );
    assert_eq!(
        got,
        Verdict::Deny,
        "an exact rule on a directory gave a child of the directory:\n{output}"
    );
    Ok(())
}

/// A deny rule inside the width of an allow rule wins. The kernel
/// cannot make a hole in a grant, so the allow rule goes into no static
/// layer; the chain of deciders applies both rules in
/// the FUSE area of the home directory: the allow rule gives the other
/// files, and the denied path stays closed.
#[test]
fn a_deny_rule_inside_an_allow_rule_wins() -> TestResult {
    let test = "fs_deny_inside_an_allow";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    // A socket with no rule would ask a question; without pentd it
    // gets the refusal at once (RN-8).
    env.block_pentd()?;
    let dir = env.home.join("src");
    let secret = dir.join("secret/key.txt");
    std::fs::create_dir_all(dir.join("secret"))?;
    std::fs::write(&secret, format!("{MARKER}\n"))?;
    let allow = format!("read {}/**", path_text(&dir)?);
    let deny = format!("deny read {}/**", path_text(&dir.join("secret"))?);
    // The positive control: without the deny rule, the allow rule
    // gives the file.
    let (got, output) = read_with(&env, std::slice::from_ref(&allow), &secret)?;
    assert_eq!(
        got,
        Verdict::Allow,
        "the positive control failed:\n{output}"
    );
    std::fs::write(dir.join("open.txt"), format!("{MARKER}\n"))?;
    let rules = [allow, deny];
    let (got, output) = read_with(&env, &rules, &dir.join("open.txt"))?;
    assert_eq!(
        got,
        Verdict::Allow,
        "the allow rule did not give a file outside the deny rule:\n{output}"
    );
    let (got, output) = read_with(&env, &rules, &secret)?;
    assert!(
        !output.contains(HELD_BACK),
        "the chain applies the rules, but pent said that it does not:\n{output}"
    );
    assert_eq!(
        got,
        Verdict::Deny,
        "the rules deny the file, but the kernel gave it:\n{output}"
    );
    Ok(())
}
