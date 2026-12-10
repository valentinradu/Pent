//! The tests of the caches: the negative cache, the cache of a file,
//! the validity time of an entry and an overflow of the watch.

use super::*;

/// A repeated probe of a missing name makes one lookup: the kernel
/// keeps the negative entry. A file that a process of the host makes
/// then becomes visible at once, long before the validity time ends.
#[test]
fn a_missing_name_is_cached_until_the_host_makes_it() -> TestResult {
    let Some(mut t) = trees()? else { return Ok(()) };
    let seen = Arc::new(Mutex::new(HashMap::new()));
    t.lookups_seen = Some(Arc::clone(&seen));
    let marker = t.real.join("made-by-host");
    let created = marker.clone();
    let out = run_sh_with(
        &t,
        r#"set -e
        i=0
        while [ $i -lt 100 ]; do [ -e "$M/later" ] && echo early; i=$((i+1)); done
        : > "$M/probed"
        j=0
        while [ ! -e "$M/made-by-host" ] && [ $j -lt 400 ]; do sleep 0.05; j=$((j+1)); done
        k=0
        while [ ! -e "$M/later" ] && [ $k -lt 40 ]; do sleep 0.05; k=$((k+1)); done
        [ -e "$M/later" ] && echo visible"#,
        move || {
            let probed = created.with_file_name("probed");
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            while !probed.exists() {
                if std::time::Instant::now() > deadline {
                    return Err("the script did not probe".into());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            std::fs::write(created.with_file_name("later"), "")?;
            std::fs::write(&created, "")?;
            Ok(())
        },
    )?;
    assert_eq!(stdout(&out), "visible\n");
    assert!(marker.exists());
    // One lookup for the 100 probes, and one more after the host made
    // the file.
    let count = lock(&seen).get(OsStr::new("later")).copied().unwrap_or(0);
    assert_eq!(count, 2, "lookups of the probed name");
    Ok(())
}

/// The first lookup in a directory watches it before the open, so a
/// name that the host makes just after the open still becomes visible.
#[test]
fn a_name_made_just_after_the_first_lookup_becomes_visible() -> TestResult {
    let Some(mut t) = trees()? else { return Ok(()) };
    std::fs::create_dir(t.real.join("fresh"))?;
    t.make_after_open = Some(("late".into(), t.real.join("fresh/late")));
    let out = run_sh(
        &t,
        r#"[ -e "$M/fresh/late" ] || echo missing
        i=0
        while [ ! -e "$M/fresh/late" ] && [ $i -lt 40 ]; do sleep 0.05; i=$((i+1)); done
        [ -e "$M/fresh/late" ] && echo visible"#,
    )?;
    assert_eq!(stdout(&out), "missing\nvisible\n");
    Ok(())
}

/// When the inotify queue overflows, the lost events stale nothing: a
/// name that the host made and a file that it changed become visible.
#[test]
fn an_overflow_of_the_watch_drops_each_cache() -> TestResult {
    let Some(mut t) = trees()? else { return Ok(()) };
    let lose = Arc::new(std::sync::atomic::AtomicU8::new(0));
    t.lose_events = Some(Arc::clone(&lose));
    std::fs::write(t.real.join("f"), "old\n")?;
    let real = t.real.clone();
    let out = run_sh_with(
        &t,
        r#"set -e
        [ -e "$M/later" ] || echo missing
        cat "$M/f"
        : > "$M/probed"
        i=0
        while [ ! -e "$M/later" ] && [ $i -lt 100 ]; do sleep 0.05; i=$((i+1)); done
        [ -e "$M/later" ] && echo visible
        cat "$M/f""#,
        move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            while !real.join("probed").exists() {
                if std::time::Instant::now() > deadline {
                    return Err("the script did not probe".into());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            // These events are lost; the next one stands for the
            // overflow.
            lose.store(1, Ordering::Release);
            std::fs::write(real.join("later"), "")?;
            std::fs::write(real.join("f"), "new\n")?;
            std::thread::sleep(Duration::from_millis(200));
            lose.store(2, Ordering::Release);
            std::fs::write(real.join("trigger"), "")?;
            Ok(())
        },
    )?;
    assert_eq!(stdout(&out), "missing\nold\nvisible\nnew\n");
    Ok(())
}

/// A write of the host through a shared `mmap` makes no inotify event.
/// The attributes live 1 s, and the new `mtime` drops the kept page
/// cache, so the program sees the new content after that time.
#[test]
fn a_write_through_a_shared_mmap_becomes_visible() -> TestResult {
    let Some(t) = trees()? else { return Ok(()) };
    // `cat` calls `fstat`, and after a read the kernel then asks for the
    // attributes anyway (the access time changed). A plain `read` asks
    // only when the attributes expired.
    if Command::new("python3").arg("-V").output().is_err() {
        let reason = "no python3 in PATH";
        assert!(
            std::env::var_os("PENT_REQUIRE_ALL_TESTS").is_none(),
            "the test does not run, and PENT_REQUIRE_ALL_TESTS is set: {reason}"
        );
        eprintln!("skip: {reason}");
        return Ok(());
    }
    let file = t.real.join("f");
    std::fs::write(&file, "old\n")?;
    let real = t.real.clone();
    let out = run_sh_with(
        &t,
        r#"set -e
        cat "$M/f"
        : > "$M/read"
        i=0
        while [ ! -e "$M/written" ] && [ $i -lt 400 ]; do sleep 0.05; i=$((i+1)); done
        sleep 1.5
        python3 -I -c 'import os, sys; sys.stdout.write(os.read(os.open(sys.argv[1], os.O_RDONLY), 4).decode())' "$M/f"
        : > "$M/done""#,
        move || {
            let wait = |name: &str| -> Result<(), Box<dyn std::error::Error>> {
                let deadline = std::time::Instant::now() + Duration::from_secs(20);
                while !real.join(name).exists() {
                    if std::time::Instant::now() > deadline {
                        return Err(format!("no {name}").into());
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Ok(())
            };
            wait("read")?;
            let f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(real.join("f"))?;
            // The `mtime` changes at the first write to the mapping;
            // the old one must be older than the time step of the disk.
            std::thread::sleep(Duration::from_millis(20));
            // SAFETY: a shared mapping of 4 bytes of an open file of 4
            // bytes; the result is checked below.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let map = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    f.as_raw_fd(),
                    0,
                )
            };
            if map == libc::MAP_FAILED {
                return Err(std::io::Error::last_os_error().into());
            }
            // The descriptor closes before the write, so its close
            // makes no `IN_CLOSE_WRITE` after it.
            drop(f);
            // SAFETY: `map` points to 4 writable bytes of the mapping.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { std::ptr::copy_nonoverlapping(b"new\n".as_ptr(), map.cast::<u8>(), 4) };
            std::fs::write(real.join("written"), "")?;
            // The mapping stays until the script ends: its end would
            // make an event.
            let waited = wait("done");
            // SAFETY: `map` is the mapping of 4 bytes from above.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::munmap(map, 4) };
            waited
        },
    )?;
    assert_eq!(stdout(&out), "old\nnew\n");
    Ok(())
}

/// A second read of a file in a watched directory makes no `READ`: the
/// kernel keeps the page cache. A change by a process of the host is
/// visible at once: the watch drops the cache of the file.
#[test]
fn a_kept_file_cache_drops_at_a_change_of_the_host() -> TestResult {
    let Some(mut t) = trees()? else { return Ok(()) };
    std::fs::write(t.real.join("f"), "old\n")?;
    let reads = Arc::new(AtomicU64::new(0));
    t.reads_seen = Some(Arc::clone(&reads));
    let real = t.real.clone();
    let seen = Arc::clone(&reads);
    let before = Arc::new(AtomicU64::new(u64::MAX));
    let kept = Arc::clone(&before);
    let out = run_sh_with(
        &t,
        r#"set -e
        cat "$M/f"
        cat "$M/f"
        : > "$M/probed"
        j=0
        while [ ! -e "$M/changed" ] && [ $j -lt 400 ]; do sleep 0.05; j=$((j+1)); done
        k=0
        while [ "$(cat "$M/f")" != new ] && [ $k -lt 40 ]; do sleep 0.05; k=$((k+1)); done
        cat "$M/f""#,
        move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            while !real.join("probed").exists() {
                if std::time::Instant::now() > deadline {
                    return Err("the script did not read".into());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            kept.store(seen.load(Ordering::Relaxed), Ordering::Relaxed);
            // The same inode, new content.
            std::fs::write(real.join("f"), "new\n")?;
            std::fs::write(real.join("changed"), "")?;
            Ok(())
        },
    )?;
    assert_eq!(stdout(&out), "old\nold\nnew\n");
    assert_eq!(
        before.load(Ordering::Relaxed),
        1,
        "two reads made more than one READ"
    );
    Ok(())
}

/// An entry and its attributes in a watched directory live long: a
/// second check of a path makes no lookup. A change of the mode by a
/// process of the host is visible at once: the watch drops the
/// attributes.
#[test]
fn a_watched_entry_lives_long_and_drops_at_a_change() -> TestResult {
    let Some(mut t) = trees()? else { return Ok(()) };
    std::fs::write(t.real.join("f"), "x")?;
    std::fs::set_permissions(t.real.join("f"), std::fs::Permissions::from_mode(0o644))?;
    let seen = Arc::new(Mutex::new(HashMap::new()));
    t.lookups_seen = Some(Arc::clone(&seen));
    let real = t.real.clone();
    let out = run_sh_with(
        &t,
        r#"set -e
        i=0
        while [ $i -lt 50 ]; do stat -c %a "$M/f" > /dev/null; sleep 0.04; i=$((i+1)); done
        stat -c %a "$M/f"
        : > "$M/probed"
        j=0
        while [ ! -e "$M/changed" ] && [ $j -lt 400 ]; do sleep 0.05; j=$((j+1)); done
        k=0
        while [ "$(stat -c %a "$M/f")" != 600 ] && [ $k -lt 40 ]; do sleep 0.05; k=$((k+1)); done
        stat -c %a "$M/f""#,
        move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            while !real.join("probed").exists() {
                if std::time::Instant::now() > deadline {
                    return Err("the script did not check".into());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            std::fs::set_permissions(real.join("f"), std::fs::Permissions::from_mode(0o600))?;
            std::fs::write(real.join("changed"), "")?;
            Ok(())
        },
    )?;
    assert_eq!(stdout(&out), "644\n600\n");
    // 2 s of checks with an entry time of 1 s would make more than one
    // lookup; the long time makes one.
    let count = lock(&seen).get(OsStr::new("f")).copied().unwrap_or(0);
    assert_eq!(
        count, 1,
        "lookups of a path that the script checked 51 times"
    );
    Ok(())
}
