//! The private `/proc` of the child (finding LS-3): the kinds of `/proc`
//! that a host gives, and the warning when the child keeps the `/proc` of
//! the host.

/// The error number that the kernel gives when it refuses a new `proc`
/// mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcDenial(pub(super) i32);

impl ProcDenial {
    /// The error of the mount that the kernel refused. Only the tests
    /// read it.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn error(self) -> std::io::Error {
        std::io::Error::from_raw_os_error(self.0)
    }

    /// The name of the error number.
    #[must_use]
    fn name(self) -> Option<&'static str> {
        match self.0 {
            libc::EPERM => Some("EPERM"),
            libc::EACCES => Some("EACCES"),
            libc::EINVAL => Some("EINVAL"),
            libc::ENOSYS => Some("ENOSYS"),
            libc::ENOMEM => Some("ENOMEM"),
            libc::EBUSY => Some("EBUSY"),
            _ => None,
        }
    }
}

impl std::fmt::Display for ProcDenial {
    /// Write the name of the error number, for example `EPERM`.
    ///
    /// The name, and not the message of the C library: a warning of pent
    /// must not hold the words that the sandbox prints for a denied
    /// access ("Operation not permitted"). A reader of the output, and a
    /// test, looks for those words.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.name() {
            Some(name) => write!(f, "{name}"),
            None => write!(f, "error number {}", self.0),
        }
    }
}

/// The kind of `/proc` that the child can get on this host.
///
/// The child needs a new PID namespace **and** a new `proc` mount to see
/// only the processes of the sandbox (finding LS-3 in
/// `docs/security/linux-sandbox.md`). The kernel gives a new `proc` mount to
/// a process that has no privilege on the host only when the mount namespace
/// already holds a `proc` mount that hides nothing. The rule is
/// `mount_too_revealing` in `fs/namespace.c`, and it looks at the mounts of
/// the namespace, not at the target of the new mount.
///
/// A container runtime hides a part of `/proc` with its own mounts, for
/// example on `/proc/acpi` and on `/proc/kcore`. Each inherited mount of a
/// child user namespace is locked, so pent can neither remove such a mount
/// nor move it away. The kernel then refuses a new `proc` mount with
/// `EPERM`, at any target: a mount on a fresh empty directory and a move of
/// it with `MS_MOVE` give the same error. Thus pent runs the command
/// without the PID namespace there, and it names what the command can see
/// (see [`ProcIsolation::warning_lines`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcIsolation {
    /// The child gets its own PID namespace and its own `proc` mount.
    Private,
    /// The kernel refuses a new `proc` mount. The child keeps the PID
    /// namespace and the `/proc` of this host.
    Shared(ProcDenial),
}

impl ProcIsolation {
    /// True when the child gets its own PID namespace and its own `/proc`.
    #[must_use]
    pub fn is_private(self) -> bool {
        matches!(self, Self::Private)
    }

    /// The lines that name what the command can see when the protection is
    /// absent. The list is empty when the child gets its own `/proc`.
    ///
    /// The caller prints one warning for each line.
    #[must_use]
    pub fn warning_lines(self) -> Vec<String> {
        self.warning_lines_from(&hidden_proc_paths_here())
    }

    /// The lines of [`ProcIsolation::warning_lines`], for the layout in
    /// `hidden`. The tests give the layout as data, so the lines do not
    /// follow the host of the test.
    pub(super) fn warning_lines_from(self, hidden: &[String]) -> Vec<String> {
        let Self::Shared(denial) = self else {
            return Vec::new();
        };
        let mut lines = vec![format!(
            "pent cannot give the command a private /proc: the kernel refuses the mount \
             with {denial}"
        )];
        if hidden.is_empty() {
            lines.push("the kernel of this host refuses a new proc mount".to_string());
        } else {
            lines.push(format!(
                "a mount hides a part of /proc ({}), as a container runtime does",
                short_list(hidden)
            ));
        }
        lines.push(
            "thus the command keeps the PID namespace of this host and sees each process of it"
                .to_string(),
        );
        lines.push(
            "the command reads /proc/<pid>/cmdline of a neighbour, and a command line can hold \
             a token"
                .to_string(),
        );
        lines.push(
            "the command can send a signal to each process of this user: pentd, the monitor, \
             the shell"
                .to_string(),
        );
        lines
    }
}

/// Whether the mode of the spawn asks for a new PID namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PidNamespace {
    /// The sandbox asks for one.
    Wanted,
    /// A run without enforcement asks for none.
    NotWanted,
}

/// The `unshare` flag for the PID namespace of the child.
///
/// The PID namespace and the private `proc` mount go together: a child in a
/// new PID namespace that keeps the `/proc` of the host reads the PIDs of
/// another namespace there, and that confuses each tool. Thus a host that
/// gives no private `proc` mount gets no PID namespace either. See
/// [`ProcIsolation`].
pub(super) fn pid_namespace_flag(wants: PidNamespace, isolation: ProcIsolation) -> libc::c_int {
    if wants == PidNamespace::Wanted && isolation.is_private() {
        libc::CLONE_NEWPID
    } else {
        0
    }
}

/// Join up to three paths for a message.
pub(super) fn short_list(paths: &[String]) -> String {
    const SHOWN: usize = 3;
    let head = paths
        .iter()
        .take(SHOWN)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    if paths.len() > SHOWN {
        format!("{head} and more")
    } else {
        head
    }
}

/// One line of `/proc/self/mountinfo`.
struct MountLine<'a> {
    /// The identifier of the mount.
    id: &'a str,
    /// The identifier of the parent mount.
    parent: &'a str,
    /// The mount point.
    mount_point: &'a str,
    /// The type of the filesystem.
    fs_type: &'a str,
}

/// Read the fields of one line of `/proc/self/mountinfo`.
///
/// The line holds the identifier of the mount, the identifier of the parent
/// mount, the device, the root, the mount point and the mount options. Then
/// come optional fields, a `-`, the type of the filesystem and the source.
fn parse_mount_line(line: &str) -> Option<MountLine<'_>> {
    let (head, tail) = line.split_once(" - ")?;
    let mut fields = head.split(' ');
    let id = fields.next()?;
    let parent = fields.next()?;
    let _device = fields.next()?;
    let _root = fields.next()?;
    let mount_point = fields.next()?;
    let fs_type = tail.split(' ').next()?;
    Some(MountLine {
        id,
        parent,
        mount_point,
        fs_type,
    })
}

/// The paths that another mount hides inside a `proc` mount.
///
/// `mountinfo` is the content of `/proc/self/mountinfo`. A mount whose
/// parent is a `proc` mount hides the part of `/proc` at its mount point.
/// This is the layout that makes the kernel refuse a new `proc` mount; see
/// [`ProcIsolation`].
///
/// The kernel makes one exception that this function does not make: a mount
/// on a directory that is permanently empty hides nothing. Thus the list can
/// name one path more than the kernel counts. The list is a message for the
/// user, and [`proc_isolation`](super::proc_isolation) gives the answer.
pub(super) fn hidden_proc_paths(mountinfo: &str) -> Vec<String> {
    let lines: Vec<MountLine<'_>> = mountinfo.lines().filter_map(parse_mount_line).collect();
    let proc_ids: Vec<&str> = lines
        .iter()
        .filter(|m| m.fs_type == "proc")
        .map(|m| m.id)
        .collect();
    let mut out: Vec<String> = lines
        .iter()
        .filter(|m| proc_ids.contains(&m.parent))
        .map(|m| m.mount_point.to_string())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The paths that another mount hides inside the `/proc` of this host.
fn hidden_proc_paths_here() -> Vec<String> {
    std::fs::read_to_string("/proc/self/mountinfo")
        .map(|text| hidden_proc_paths(&text))
        .unwrap_or_default()
}
