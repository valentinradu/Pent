//! The access of a graft: its byte on the channel, its mount attributes,
//! and the access that the rights of a grant give.

/// `MOUNT_ATTR_RDONLY` of `mount_setattr(2)`.
const MOUNT_ATTR_RDONLY: u64 = 1;
/// `MOUNT_ATTR_NOEXEC` of `mount_setattr(2)`.
const MOUNT_ATTR_NOEXEC: u64 = 8;

/// The access of a graft.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GraftAccess {
    /// Read and list (`MOUNT_ATTR_RDONLY` and `MOUNT_ATTR_NOEXEC`).
    Read,
    /// Read, list and run programs (`MOUNT_ATTR_RDONLY`).
    ReadExec,
    /// Read, list and write (`MOUNT_ATTR_NOEXEC`).
    Write,
    /// Each access of the real filesystem.
    WriteExec,
}

impl GraftAccess {
    pub(super) const fn byte(self) -> u8 {
        match self {
            Self::Read => 0,
            Self::ReadExec => 1,
            Self::Write => 2,
            Self::WriteExec => 3,
        }
    }

    pub(super) const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Read),
            1 => Some(Self::ReadExec),
            2 => Some(Self::Write),
            3 => Some(Self::WriteExec),
            _ => None,
        }
    }

    /// The attributes of `mount_setattr(2)` that the graft gets.
    pub(super) const fn attributes(self) -> u64 {
        match self {
            Self::Read => MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOEXEC,
            Self::ReadExec => MOUNT_ATTR_RDONLY,
            Self::Write => MOUNT_ATTR_NOEXEC,
            Self::WriteExec => 0,
        }
    }

    /// The access of a graft of `kind`, or `None` for a kind that a graft
    /// cannot give alone: a listing would also give the content.
    pub(crate) const fn of_kind(kind: pent_rules::FileKind) -> Option<Self> {
        match kind {
            pent_rules::FileKind::Read => Some(Self::Read),
            pent_rules::FileKind::Exec => Some(Self::ReadExec),
            pent_rules::FileKind::Write => Some(Self::Write),
            pent_rules::FileKind::List => None,
        }
    }

    /// Return true if this access gives each access of `other`.
    pub(super) const fn covers(self, other: Self) -> bool {
        let (w, x) = self.parts();
        let (ow, ox) = other.parts();
        (w || !ow) && (x || !ox)
    }

    /// Write and exec.
    pub(super) const fn parts(self) -> (bool, bool) {
        match self {
            Self::Read => (false, false),
            Self::ReadExec => (false, true),
            Self::Write => (true, false),
            Self::WriteExec => (true, true),
        }
    }
}

/// The access of a graft that the Landlock rights `rights` of a grant
/// give, or `None` when a graft would give more: a graft needs the right to
/// read files and to list.
pub(super) fn access_of_rights(rights: u64) -> Option<GraftAccess> {
    use crate::linux_landlock::access;
    if rights & access::READ != access::READ {
        return None;
    }
    let write = rights & access::WRITE_FILE != 0;
    let exec = rights & access::EXECUTE != 0;
    Some(match (write, exec) {
        (false, false) => GraftAccess::Read,
        (false, true) => GraftAccess::ReadExec,
        (true, false) => GraftAccess::Write,
        (true, true) => GraftAccess::WriteExec,
    })
}

/// The kind of a rule that a graft of `access` stands for.
pub(super) const fn kind_of_access(access: GraftAccess) -> pent_rules::FileKind {
    match access {
        GraftAccess::Read => pent_rules::FileKind::Read,
        GraftAccess::ReadExec => pent_rules::FileKind::Exec,
        GraftAccess::Write | GraftAccess::WriteExec => pent_rules::FileKind::Write,
    }
}
