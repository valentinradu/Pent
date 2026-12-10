//! The tests of the operations through a real FUSE mount.

use super::*;

#[test]
fn lookup_getattr_and_read() -> TestResult {
    let Some(t) = trees()? else { return Ok(()) };
    std::fs::write(t.real.join("a.txt"), "hello\n")?;
    let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(t.real.join("big"), &big)?;
    std::fs::create_dir(t.real.join("d"))?;
    let out = run_sh(
        &t,
        r#"set -e
        stat -c '%s %F' "$M/a.txt"
        stat -c '%F' "$M/d"
        cat "$M/a.txt"
        test -e "$M/none" || echo missing
        cmp "$M/big" "$T/big" && echo same"#
            .replace("$T", &t.real.to_string_lossy())
            .as_str(),
    )?;
    assert_eq!(
        stdout(&out),
        "6 regular file\ndirectory\nhello\nmissing\nsame\n"
    );
    Ok(())
}

#[test]
fn a_write_in_the_root_waits_for_its_first_getattr() -> TestResult {
    let Some(t) = trees()? else { return Ok(()) };
    let out = run_raw(
        &t,
        r#"printf a > "$M/early" 2>/dev/null || echo refused
        stat "$M" > /dev/null
        printf b > "$M/late" && echo written"#,
        || Ok(()),
    )?;
    assert_eq!(stdout(&out), "refused\nwritten\n");
    assert!(!t.real.join("early").exists());
    assert_eq!(std::fs::read_to_string(t.real.join("late"))?, "b");
    Ok(())
}

#[test]
fn create_write_and_modes() -> TestResult {
    let Some(t) = trees()? else { return Ok(()) };
    run_sh(
        &t,
        r#"set -e
        umask 002
        printf new > "$M/new.txt"
        printf more >> "$M/new.txt"
        mkdir "$M/sub"
        umask 077
        printf s > "$M/secret""#,
    )?;
    assert_eq!(std::fs::read_to_string(t.real.join("new.txt"))?, "newmore");
    // The umask of the program decides the mode, not the umask of pent.
    assert_eq!(mode(&t.real.join("new.txt"))?, 0o664);
    assert_eq!(mode(&t.real.join("sub"))?, 0o775);
    assert_eq!(mode(&t.real.join("secret"))?, 0o600);
    Ok(())
}

#[test]
fn rename_unlink_mkdir_and_rmdir() -> TestResult {
    let Some(t) = trees()? else { return Ok(()) };
    std::fs::write(t.real.join("a"), "a")?;
    std::fs::write(t.real.join("gone"), "x")?;
    std::fs::write(t.real.join("target"), "old")?;
    std::fs::create_dir(t.real.join("full"))?;
    std::fs::write(t.real.join("full/f"), "f")?;
    let out = run_sh(
        &t,
        r#"set -e
        mkdir "$M/d" "$M/empty"
        mv "$M/a" "$M/b"
        mv "$M/b" "$M/d/c"
        rm "$M/gone"
        rmdir "$M/empty"
        rmdir "$M/full" 2>/dev/null || echo notempty
        printf new > "$M/target.tmp.1"
        mv "$M/target.tmp.1" "$M/target"
        cat "$M/target""#,
    )?;
    assert_eq!(stdout(&out), "notempty\nnew");
    assert_eq!(std::fs::read_to_string(t.real.join("d/c"))?, "a");
    assert!(!t.real.join("a").exists());
    assert!(!t.real.join("b").exists());
    assert!(!t.real.join("gone").exists());
    assert!(!t.real.join("empty").exists());
    assert!(t.real.join("full/f").exists());
    assert_eq!(std::fs::read_to_string(t.real.join("target"))?, "new");
    assert!(!t.real.join("target.tmp.1").exists());
    Ok(())
}

#[test]
fn setattr_mode_size_and_times() -> TestResult {
    let Some(t) = trees()? else { return Ok(()) };
    std::fs::write(t.real.join("f"), "0123456789")?;
    std::fs::write(t.real.join("g"), "content")?;
    let out = run_sh(
        &t,
        r#"set -e
        chmod 600 "$M/f"
        truncate -s 4 "$M/f"
        touch -m -d @1000000000 "$M/f"
        : > "$M/g"
        stat -c '%a %s %Y' "$M/f""#,
    )?;
    assert_eq!(stdout(&out), "600 4 1000000000\n");
    assert_eq!(mode(&t.real.join("f"))?, 0o600);
    assert_eq!(std::fs::read(t.real.join("f"))?, b"0123");
    let mtime = std::fs::metadata(t.real.join("f"))?
        .modified()?
        .duration_since(UNIX_EPOCH)?;
    assert_eq!(mtime.as_secs(), 1_000_000_000);
    assert_eq!(std::fs::read(t.real.join("g"))?, b"");
    Ok(())
}

#[test]
fn readdir_lists_all_names() -> TestResult {
    let Some(t) = trees()? else { return Ok(()) };
    std::fs::write(t.real.join("x"), "")?;
    std::fs::write(t.real.join(".hidden"), "")?;
    std::fs::create_dir(t.real.join("many"))?;
    // More names than one reply holds, so that `readdir` must go on
    // from an offset.
    for i in 0..600 {
        std::fs::write(
            t.real.join(format!("many/entry-with-a-long-name-{i:04}")),
            "",
        )?;
    }
    let out = run_sh(
        &t,
        r#"set -e
        ls -a "$M" | tr '\n' ' '
        echo
        ls "$M/many" | wc -l
        ls "$M/many" | sort -u | wc -l"#,
    )?;
    let text = stdout(&out);
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some(". .. .hidden many x "));
    assert_eq!(lines.next().map(str::trim), Some("600"));
    assert_eq!(lines.next().map(str::trim), Some("600"));
    Ok(())
}

#[test]
fn symlink_exec_access_and_statfs() -> TestResult {
    let Some(t) = trees()? else { return Ok(()) };
    std::os::unix::fs::symlink("/nowhere/target", t.real.join("link"))?;
    let script = t.real.join("run.sh");
    std::fs::write(&script, "#!/bin/sh\necho ran\n")?;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))?;
    std::fs::write(t.real.join("ro"), "r")?;
    std::fs::set_permissions(t.real.join("ro"), std::fs::Permissions::from_mode(0o444))?;
    let out = run_sh(
        &t,
        r#"set -e
        readlink "$M/link"
        "$M/run.sh"
        test -x "$M/run.sh" && echo x
        test -w "$M/ro" || echo notw
        stat -f -c '%l' "$M""#,
    )?;
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines.get(..4),
        Some(&["/nowhere/target", "ran", "x", "notw"][..])
    );
    assert!(lines
        .get(4)
        .is_some_and(|l| l.parse::<u32>().is_ok_and(|n| n > 0)));
    Ok(())
}

#[test]
fn a_node_follows_its_inode_after_a_host_rename() -> TestResult {
    let Some(t) = trees()? else { return Ok(()) };
    std::fs::write(t.real.join("before"), "data")?;
    // The script opens the file and says so. The host renames the file
    // and says so. Then the script reads the open file and the new
    // name.
    let out = run_sh_with(
        &t,
        r#"set -e
        stat -c %i "$M/before"
        exec 3< "$M/before"
        : > "$M/opened"
        i=0
        while [ ! -e "$M/renamed" ] && [ $i -lt 400 ]; do sleep 0.05; i=$((i+1)); done
        cat <&3
        echo
        cat "$M/after"
        echo
        stat -c %i "$M/after""#,
        || {
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            while !t.real.join("opened").exists() {
                if std::time::Instant::now() > deadline {
                    return Err("the script did not open the file".into());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            std::fs::rename(t.real.join("before"), t.real.join("after"))?;
            std::fs::write(t.real.join("renamed"), "")?;
            Ok(())
        },
    )?;
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.get(1..3), Some(&["data", "data"][..]));
    // One inode under two names is one node, with one number.
    assert_eq!(lines.first(), lines.get(3));
    Ok(())
}

#[test]
fn a_slow_lookup_blocks_no_other_lookup_in_its_directory() -> TestResult {
    let Some(mut t) = trees()? else { return Ok(()) };
    std::fs::write(t.real.join("slow"), "")?;
    std::fs::write(t.real.join("fast"), "")?;
    t.slow_lookup = Some(("slow".into(), Duration::from_secs(3)));
    // Both names are in the root. Without `FUSE_PARALLEL_DIROPS` the
    // kernel sends one lookup at a time in a directory, and without a
    // thread for each request the server answers one at a time: in both
    // cases the lookup of "fast" waits for the lookup of "slow".
    let out = run_sh(
        &t,
        r#"set -e
        stat "$M/slow" > /dev/null &
        sleep 0.3
        start=$(date +%s%N)
        stat "$M/fast" > /dev/null
        end=$(date +%s%N)
        echo $(( (end - start) / 1000000 ))
        wait"#,
    )?;
    let millis: u64 = stdout(&out).trim().parse()?;
    assert!(millis < 1500, "the fast lookup took {millis} ms");
    Ok(())
}

#[test]
fn the_mount_has_nosuid_and_nodev() -> TestResult {
    let Some(t) = trees()? else { return Ok(()) };
    let out = run_sh(&t, r#"grep " $M " /proc/self/mountinfo"#)?;
    let line = stdout(&out);
    let opts = line.split_whitespace().nth(5).unwrap_or_default();
    let opts: Vec<&str> = opts.split(',').collect();
    assert!(opts.contains(&"nosuid"), "{line}");
    assert!(opts.contains(&"nodev"), "{line}");
    assert!(line.contains(" fuse pent "), "{line}");
    Ok(())
}
