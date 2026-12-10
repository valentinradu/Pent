//! The mask over `/etc/machine-id`: the child sees one random identifier
//! for each run.

use super::binds::mkdir_if_missing;
use super::mounts::{bind_readonly, to_cstring};
use super::private::PrivatePlan;
use super::raw::{last_err, write_all_fd, write_stderr_static};
use std::ffi::CString;
use std::path::{Path, PathBuf};

/// The files that hold the fixed identifier of the machine: the file of
/// systemd, and the copy of D-Bus that some distributions keep. The child
/// sees one random identifier for each run in their place (see
/// [`MachineIdMask`]).
const MACHINE_ID_PATHS: &[&str] = &["/etc/machine-id", "/var/lib/dbus/machine-id"];

/// The length of a machine identifier: 32 hexadecimal digits and a newline.
const MACHINE_ID_LEN: usize = 33;

/// The mask over `/etc/machine-id`.
///
/// The child sees a random identifier for each run, read-only. A program
/// that needs a machine identifier (a D-Bus client, a library of systemd)
/// keeps working, and the identifier neither names the machine nor links
/// two runs.
///
/// The child writes the file in a small tmpfs on `stage`, binds the file
/// over `target`, and then detaches the tmpfs and removes `stage`. The bind
/// keeps the file, and no path of the child shows the stage.
#[derive(Debug)]
pub(super) struct MachineIdMask {
    /// The files that the mask covers: the canonical path of each file of
    /// [`MACHINE_ID_PATHS`] that exists.
    pub(super) targets: Vec<CString>,
    /// The mount point of the stage, inside a private tmpfs of the child.
    pub(super) stage: CString,
    /// The file in the stage.
    pub(super) file: CString,
    /// The identifier and its newline.
    pub(super) content: [u8; MACHINE_ID_LEN],
}

/// Return the text of a machine identifier from 16 random bytes.
///
/// The text has the form of the systemd format: 32 lowercase hexadecimal
/// digits, a newline, and the bits of a version 4 UUID, as
/// `systemd-machine-id-setup` makes them.
pub(super) fn machine_id_text(mut bytes: [u8; 16]) -> [u8; MACHINE_ID_LEN] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    if let Some(b) = bytes.get_mut(6) {
        *b = (*b & 0x0f) | 0x40;
    }
    if let Some(b) = bytes.get_mut(8) {
        *b = (*b & 0x3f) | 0x80;
    }
    // A nibble is below 16, so the lookup never misses.
    let hex = |nibble: u8| HEX.get(usize::from(nibble)).copied().unwrap_or(b'0');
    let mut text = [b'\n'; MACHINE_ID_LEN];
    let (pairs, _newline) = text.as_chunks_mut::<2>();
    for ([high, low], byte) in pairs.iter_mut().zip(bytes) {
        *high = hex(byte >> 4);
        *low = hex(byte & 0x0f);
    }
    text
}

/// Return 16 bytes from the random source of the kernel, or `None` when
/// `getrandom(2)` fails.
fn random_bytes() -> Option<[u8; 16]> {
    let mut bytes = [0u8; 16];
    // SAFETY: getrandom(2) writes at most `bytes.len()` bytes into the
    // buffer. A request of 16 bytes is never short after the pool is ready,
    // and the length check below catches a short read anyway.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ret = unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), 0) };
    (usize::try_from(ret).ok() == Some(bytes.len())).then_some(bytes)
}

/// Return the canonical path of each file of `paths` that exists as a
/// regular file and that no private tmpfs hides, without duplicates (on
/// most hosts the copy of D-Bus is a link to `/etc/machine-id`).
pub(super) fn machine_id_targets(paths: &[&Path], private: &PrivatePlan) -> Vec<PathBuf> {
    let mut targets: Vec<PathBuf> = Vec::new();
    for path in paths {
        let Ok(real) = std::fs::canonicalize(path) else {
            continue;
        };
        if real.is_file() && !private.hides(&real) && !targets.contains(&real) {
            targets.push(real);
        }
    }
    targets
}

/// Plan the mask over the files of [`MACHINE_ID_PATHS`].
///
/// `None` when the host has none of them, or when a private tmpfs hides
/// them already. `Some(Err(paths))` when the child cannot write a random
/// identifier (no private tmpfs for the stage, or no random bytes): the
/// child then hides each file with an empty one, so the protection never
/// goes in silence.
pub(super) fn plan_machine_id(
    private: &PrivatePlan,
) -> Option<Result<MachineIdMask, Vec<PathBuf>>> {
    let paths: Vec<&Path> = MACHINE_ID_PATHS.iter().map(Path::new).collect();
    let real = machine_id_targets(&paths, private);
    if real.is_empty() {
        return None;
    }
    let Some(targets) = real
        .iter()
        .map(|p| to_cstring(p))
        .collect::<Option<Vec<_>>>()
    else {
        return Some(Err(real));
    };
    let stage_dir = private
        .covered
        .first()
        .map(|root| root.join(".pent-machine-id"));
    let (Some(stage_dir), Some(bytes)) = (stage_dir, random_bytes()) else {
        return Some(Err(real));
    };
    let (Some(stage), Some(file)) = (
        to_cstring(&stage_dir),
        to_cstring(&stage_dir.join("machine-id")),
    ) else {
        return Some(Err(real));
    };
    Some(Ok(MachineIdMask {
        targets,
        stage,
        file,
        content: machine_id_text(bytes),
    }))
}

impl MachineIdMask {
    /// Write the identifier and bind it over each target. Async-signal-safe.
    ///
    /// # Errors
    /// Returns the OS error of the stage, of the file or of a mount.
    pub(super) fn apply(&self) -> std::io::Result<()> {
        mkdir_if_missing(&self.stage, 0o700)?;
        // SAFETY: mount(2) with NUL-terminated strings that the parent
        // prepared.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe {
            libc::mount(
                c"tmpfs".as_ptr(),
                self.stage.as_ptr(),
                c"tmpfs".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                c"size=4k,mode=0700".as_ptr().cast(),
            )
        };
        if ret != 0 {
            return Err(last_err(b"pent: cannot make the stage of the machine-id\n"));
        }
        // SAFETY: open(2) with a NUL-terminated string that the parent
        // prepared. The file is new in the empty tmpfs of the stage.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let fd = unsafe {
            libc::open(
                self.file.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_CLOEXEC,
                0o444,
            )
        };
        if fd < 0 {
            return Err(last_err(b"pent: cannot make the machine-id of the run\n"));
        }
        let written = write_all_fd(fd, &self.content);
        // SAFETY: `fd` is the descriptor that this function opened.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::close(fd) };
        written?;
        for target in &self.targets {
            bind_readonly(&self.file, target, 0)?;
        }
        // The bind holds the file, so the stage can go. A stage that stays
        // shows only an empty directory, thus a failure is not fatal.
        // SAFETY: umount2(2) and rmdir(2) with a NUL-terminated string that
        // the parent prepared.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let gone = unsafe {
            libc::umount2(self.stage.as_ptr(), libc::MNT_DETACH) == 0
                && libc::rmdir(self.stage.as_ptr()) == 0
        };
        if !gone {
            write_stderr_static(b"pent: cannot remove the stage of the machine-id\n");
        }
        Ok(())
    }
}
