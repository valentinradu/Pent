//! The tests of the pure helpers: the mount options, the check of a
//! name, the times and the setting of the allocator.

use super::*;

/// After the setting, a buffer of the size of a reader of `fuser`
/// comes from its own mapping, also after the free of an earlier one.
/// glibc rounds a mapped block up to whole pages, so the request of one
/// page and a few bytes more gives almost one more page. A block of a heap
/// gives at most a few words more than the request. The size of the header
/// changes between versions of glibc (16 bytes, or 24 on Ubuntu 24.04),
/// so the test does not count it.
#[cfg(target_env = "gnu")]
#[test]
fn a_large_buffer_keeps_its_own_mapping_after_a_free() {
    super::keep_large_buffers_in_mmap();
    const READ_BUFFER: usize = 16 * 1024 * 1024 + 4096;
    // Far above the rounding of a heap block, far below a page.
    const MAPPED_EXTRA: usize = 1024;
    for _ in 0..3 {
        let buffer = vec![0_u8; READ_BUFFER];
        // SAFETY: the pointer comes from the global allocator (malloc
        // of glibc), and the buffer lives until after the call.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let usable = unsafe { libc::malloc_usable_size(buffer.as_ptr().cast_mut().cast()) };
        let extra = usable.saturating_sub(READ_BUFFER);
        assert!(extra > MAPPED_EXTRA, "a block of a heap: {usable} bytes");
        drop(buffer);
    }
}

#[test]
fn option_text_has_the_numbers() {
    let mut opts = OptionBuf::new();
    opts.push(b"fd=");
    opts.push_num(7, 10);
    opts.push(b",rootmode=");
    opts.push_num(0o40000, 8);
    opts.push(b",user_id=");
    opts.push_num(0, 10);
    opts.push(b",group_id=");
    opts.push_num(u32::MAX, 10);
    assert_eq!(
        opts.text(),
        b"fd=7,rootmode=40000,user_id=0,group_id=4294967295"
    );
    assert_eq!(opts.buf.get(opts.len), Some(&0));
}

#[test]
fn option_text_is_cut_and_keeps_the_nul() {
    let mut opts = OptionBuf::new();
    for _ in 0..20 {
        opts.push(b"abcdefgh");
    }
    assert_eq!(opts.len, opts.buf.len() - 1);
    assert_eq!(opts.buf.last(), Some(&0));
}

#[test]
fn component_refuses_names_that_leave_the_directory() {
    for bad in ["", ".", "..", "a/b", "/", "a\0b"] {
        assert_eq!(component(OsStr::new(bad)), Err(Errno::EINVAL), "{bad:?}");
    }
    assert!(component(OsStr::new("...")).is_ok());
    assert!(component(OsStr::new(".hidden")).is_ok());
}

#[test]
fn negative_times_survive() {
    let t = time_of(-2, 500);
    let ts = timespec_of(Some(TimeOrNow::SpecificTime(t)));
    assert_eq!((ts.tv_sec, ts.tv_nsec), (-2, 500));
    let ts = timespec_of(Some(TimeOrNow::SpecificTime(time_of(-3, 0))));
    assert_eq!((ts.tv_sec, ts.tv_nsec), (-3, 0));
    let t = time_of(1_000_000_000, 7);
    let ts = timespec_of(Some(TimeOrNow::SpecificTime(t)));
    assert_eq!((ts.tv_sec, ts.tv_nsec), (1_000_000_000, 7));
    assert_eq!(timespec_of(None).tv_nsec, libc::UTIME_OMIT);
}
