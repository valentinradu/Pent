//! The commands of the old flow are gone (`PLAN.md`, step 9.1): each one is
//! a usage error of the command line, with the status 2, and it touches no
//! file.

use std::process::Command;

const PENT: &str = env!("CARGO_BIN_EXE_pent");

#[test]
fn the_commands_of_the_old_flow_are_usage_errors() -> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    for args in [
        &["watch", "--yes", "--", "true"][..],
        &["trust", "tool", "--yes"][..],
        &["untrust", "tool"][..],
        &["profile", "list"][..],
        &["run", "-w", "--trace", "--", "true"][..],
        &["run", "-w", "--profile", "claude", "--", "true"][..],
        &["config", "add", "@npm"][..],
    ] {
        let out = Command::new(PENT)
            .args(args)
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path().join("config"))
            .env("XDG_STATE_HOME", home.path().join("state"))
            .output()?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    // A usage error writes nothing.
    assert_eq!(std::fs::read_dir(home.path())?.count(), 0);
    Ok(())
}
