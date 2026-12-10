//! The pure helpers of the supervisor: they parse a path, the text of
//! `/proc`, an address and the bytes of a message. They read no memory of
//! the child.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use pent_rules::lexical_normal;

use crate::linux_unixconn::UnixAddr;

/// Make the raw path `raw` absolute. `base` gives the directory for a
/// relative path (the working directory).
pub(super) fn resolve_path(raw: &[u8], base: impl FnOnce() -> Option<PathBuf>) -> Option<PathBuf> {
    let raw = Path::new(OsStr::from_bytes(raw));
    if raw.is_absolute() {
        return Some(lexical_normal(raw));
    }
    let base = base()?;
    if !base.is_absolute() {
        return None; // for example "pipe:[123]" or "anon_inode:..."
    }
    let rel = raw.strip_prefix("/").unwrap_or(raw);
    Some(lexical_normal(&base.join(rel)))
}

/// Return the `Tgid` field of the text of `/proc/<tid>/status`.
pub(super) fn parse_tgid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Tgid:"))
        .and_then(|v| v.trim().parse().ok())
}

/// Split the remote range `[addr, addr + len)` at page boundaries, so that a
/// read can stop at an unmapped page. `len` must not be larger than `page`.
/// Returns the ranges and their count.
pub(super) fn remote_ranges(addr: u64, len: usize, page: usize) -> ([(u64, usize); 2], usize) {
    let page64 = page as u64;
    let to_end = usize::try_from(page64 - addr % page64).unwrap_or(page);
    let first = len.min(to_end);
    let second = len - first;
    let ranges = [(addr, first), (addr.wrapping_add(first as u64), second)];
    (ranges, if second == 0 { 1 } else { 2 })
}

/// Make the address of a `connect()` to a Unix socket from the bytes of
/// `sun_path` (the `sockaddr_un` without the family field). Returns `None`
/// for an unnamed socket and for a path that does not resolve.
pub(super) fn unix_target(
    sun_path: &[u8],
    resolve: impl FnOnce(&[u8]) -> Option<PathBuf>,
) -> Option<UnixAddr> {
    match sun_path.split_first() {
        None => None,
        Some((0, name)) => {
            // The abstract name ends with the address, not with a zero
            // byte, and it can hold any byte.
            let end = name.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
            let name = name.get(..end)?;
            Some(UnixAddr::Abstract(
                String::from_utf8_lossy(name).into_owned(),
            ))
        }
        Some(_) => {
            let end = sun_path
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(sun_path.len());
            let raw = sun_path.get(..end)?;
            resolve(raw).map(UnixAddr::Path)
        }
    }
}

/// The fields of a `struct msghdr` that the control of the Unix sockets
/// needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct MsgHdr {
    /// `msg_name`: the address of the message, or 0.
    pub(super) name: u64,
    /// `msg_namelen`: the length of the address.
    pub(super) namelen: u64,
    /// `msg_iov`: the array of the payload ranges.
    pub(super) iov: u64,
    /// `msg_iovlen`: the number of entries of that array.
    pub(super) iovlen: u64,
    /// `msg_controllen`: the length of the ancillary data.
    pub(super) controllen: u64,
}

/// The size of `struct msghdr`.
pub(super) const MSGHDR_LEN: usize = std::mem::size_of::<libc::msghdr>();
/// The size of `struct mmsghdr`.
pub(super) const MMSGHDR_LEN: usize = std::mem::size_of::<libc::mmsghdr>();
/// The size of `struct iovec`.
pub(super) const IOVEC_LEN: usize = std::mem::size_of::<libc::iovec>();
/// `UIO_MAXIOV`: the greatest number of entries that the kernel takes in
/// an `iovec` array and in one `sendmmsg(2)`.
pub(super) const UIO_MAXIOV: usize = 1024;

/// Read the machine word at `at` in `bytes`.
pub(super) fn word(bytes: &[u8], at: usize) -> Option<u64> {
    let end = at.checked_add(std::mem::size_of::<u64>())?;
    let b = bytes.get(at..end)?;
    Some(u64::from_ne_bytes(<[u8; 8]>::try_from(b).ok()?))
}

/// Read the 32-bit value at `at` in `bytes`.
pub(super) fn word32(bytes: &[u8], at: usize) -> Option<u64> {
    let end = at.checked_add(std::mem::size_of::<u32>())?;
    let b = bytes.get(at..end)?;
    Some(u64::from(u32::from_ne_bytes(<[u8; 4]>::try_from(b).ok()?)))
}

/// Read the fields of a `struct msghdr` from its bytes. The offsets come
/// from the type of the C library, so they follow the ABI of the target.
pub(super) fn parse_msghdr(bytes: &[u8]) -> Option<MsgHdr> {
    // `msg_namelen` is a `socklen_t` (32 bits); the other fields are
    // machine words.
    Some(MsgHdr {
        name: word(bytes, std::mem::offset_of!(libc::msghdr, msg_name))?,
        namelen: word32(bytes, std::mem::offset_of!(libc::msghdr, msg_namelen))?,
        iov: word(bytes, std::mem::offset_of!(libc::msghdr, msg_iov))?,
        iovlen: word(bytes, std::mem::offset_of!(libc::msghdr, msg_iovlen))?,
        controllen: word(bytes, std::mem::offset_of!(libc::msghdr, msg_controllen))?,
    })
}

/// Read the `(address, length)` pairs of an `iovec` array from its bytes.
/// The result holds one entry for each `iovec` that the array has.
pub(super) fn parse_iovecs(bytes: &[u8], count: usize) -> Vec<(u64, usize)> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let at = i.saturating_mul(IOVEC_LEN);
        let (Some(base), Some(len)) = (
            word(bytes, at + std::mem::offset_of!(libc::iovec, iov_base)),
            word(bytes, at + std::mem::offset_of!(libc::iovec, iov_len)),
        ) else {
            break;
        };
        let Ok(len) = usize::try_from(len) else {
            break;
        };
        out.push((base, len));
    }
    out
}
