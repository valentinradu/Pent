//! The tests of the pure helpers: the parse of a message, a path, the
//! text of `/proc` and an address.

use super::*;

/// The offsets of `struct msghdr` and the parse of its fields.
#[test]
fn msghdr_fields_come_from_the_bytes() {
    assert_eq!(MSGHDR_LEN, 56, "the layout of a 64-bit kernel");
    assert_eq!(MMSGHDR_LEN, 64);
    assert_eq!(IOVEC_LEN, 16);
    let mut bytes = [0u8; MSGHDR_LEN];
    let put = |b: &mut [u8; MSGHDR_LEN], at: usize, v: u64| {
        if let Some(slot) = b.get_mut(at..at + 8) {
            slot.copy_from_slice(&v.to_ne_bytes());
        }
    };
    put(
        &mut bytes,
        std::mem::offset_of!(libc::msghdr, msg_name),
        0x11,
    );
    put(
        &mut bytes,
        std::mem::offset_of!(libc::msghdr, msg_namelen),
        110,
    );
    put(
        &mut bytes,
        std::mem::offset_of!(libc::msghdr, msg_iov),
        0x22,
    );
    put(
        &mut bytes,
        std::mem::offset_of!(libc::msghdr, msg_iovlen),
        2,
    );
    put(
        &mut bytes,
        std::mem::offset_of!(libc::msghdr, msg_controllen),
        16,
    );
    assert_eq!(
        parse_msghdr(&bytes),
        Some(MsgHdr {
            name: 0x11,
            namelen: 110,
            iov: 0x22,
            iovlen: 2,
            controllen: 16,
        })
    );
    // `msg_namelen` is 32 bits wide: the next field does not leak in.
    assert_eq!(parse_msghdr(&[0u8; 8]), None);
}

/// The payload ranges come from the `iovec` array of the message.
#[test]
fn iovecs_give_the_payload_ranges() {
    let mut bytes = [0u8; 2 * IOVEC_LEN];
    let put = |b: &mut [u8], at: usize, v: u64| {
        if let Some(slot) = b.get_mut(at..at + 8) {
            slot.copy_from_slice(&v.to_ne_bytes());
        }
    };
    put(&mut bytes, 0, 0x1000);
    put(&mut bytes, 8, 4);
    put(&mut bytes, IOVEC_LEN, 0x2000);
    put(&mut bytes, IOVEC_LEN + 8, 7);
    assert_eq!(parse_iovecs(&bytes, 2), vec![(0x1000, 4), (0x2000, 7)]);
    // A count above the bytes stops at the end of the array.
    assert_eq!(parse_iovecs(&bytes, 4), vec![(0x1000, 4), (0x2000, 7)]);
    assert!(parse_iovecs(&[], 2).is_empty());
}

// ── Flags and paths ────────────────────────────────────────────────────

#[test]
fn resolve_uses_the_base_only_for_relative_paths() {
    let base = || Some(PathBuf::from("/work/dir"));
    assert_eq!(
        resolve_path(b"/etc/passwd", base),
        Some(PathBuf::from("/etc/passwd"))
    );
    assert_eq!(
        resolve_path(b"x/../y", base),
        Some(PathBuf::from("/work/dir/y"))
    );
    assert_eq!(resolve_path(b"../z", base), Some(PathBuf::from("/work/z")));
    assert_eq!(resolve_path(b"x", || Some(PathBuf::from("pipe:[7]"))), None);
    assert_eq!(resolve_path(b"x", || None), None);
}

#[test]
fn tgid_is_parsed_from_status() {
    let status =
        "Name:\tnode\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t4242\nNgid:\t0\nPid:\t4250\n";
    assert_eq!(parse_tgid(status), Some(4242));
    assert_eq!(parse_tgid("Name:\tx\n"), None);
}

#[test]
fn remote_ranges_split_at_the_page_end() {
    let (r, n) = remote_ranges(0x1000, 4096, 4096);
    assert_eq!((n, r[0]), (1, (0x1000, 4096)));
    let (r, n) = remote_ranges(0x1ff0, 4096, 4096);
    assert_eq!(n, 2);
    assert_eq!(r[0], (0x1ff0, 16));
    assert_eq!(r[1], (0x2000, 4080));
    let (r, n) = remote_ranges(0x1ff0, 8, 4096);
    assert_eq!((n, r[0]), (1, (0x1ff0, 8)));
}

#[test]
fn unix_targets() {
    let resolve = |raw: &[u8]| resolve_path(raw, || Some(PathBuf::from("/cwd")));
    let target = |bytes: &[u8]| unix_target(bytes, resolve);
    let path = |p: &str| Some(UnixAddr::Path(PathBuf::from(p)));
    let name = |n: &str| Some(UnixAddr::Abstract(n.to_string()));
    assert_eq!(target(b"/run/x.sock\0\0"), path("/run/x.sock"));
    assert_eq!(target(b"rel.sock"), path("/cwd/rel.sock"));
    assert_eq!(target(b"\0abstract"), name("abstract"));
    // The kernel keeps the whole address of an abstract name, so the
    // trailing zero bytes of the buffer do not belong to it.
    assert_eq!(target(b"\0abs\0\0"), name("abs"));
    assert_eq!(target(b""), None);
    assert_eq!(target(b"/run/x.sock"), path("/run/x.sock"));
}
