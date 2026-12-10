//! The times of the protocol: the time of a message and the deadline of an
//! access, with the deadlines of each kind of access.

use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

/// The longest deadline of a question. The longest deadline of the design is
/// 120 s (section 7), so this limit leaves room and stays far from an
/// overflow of `Instant`.
pub const MAX_DEADLINE: Duration = Duration::from_secs(600);

/// The deadline of a file access, a Unix socket and a port on localhost.
pub const FILE_DEADLINE: Duration = Duration::from_secs(120);

/// The deadline of a connection through the proxy.
pub const PROXY_DEADLINE: Duration = Duration::from_secs(20);

/// The deadline of a DNS query. glibc waits 5 s, so pent answers before.
pub const DNS_DEADLINE: Duration = Duration::from_secs(4);

/// A deadline is longer than [`MAX_DEADLINE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the deadline of {0} ms is longer than the limit of {limit} s", limit = MAX_DEADLINE.as_secs())]
pub struct DeadlineTooLong(u64);

/// A time as milliseconds since 1970-01-01 UTC. A time before 1970 is
/// negative, so a host with a wrong clock can still send each message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Timestamp(pub i64);

impl Timestamp {
    /// The time of `time`, in whole milliseconds. A time out of the range of
    /// `i64` gives the nearest limit.
    #[must_use]
    pub(crate) fn from_system_time(time: SystemTime) -> Self {
        let millis = |d: Duration| i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
        match time.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(after) => Self(millis(after)),
            Err(before) => Self(millis(before.duration()).saturating_neg()),
        }
    }

    /// The time now.
    #[must_use]
    pub fn now() -> Self {
        Self::from_system_time(SystemTime::now())
    }

    /// The time as a `SystemTime`, or `None` when the platform cannot hold
    /// it.
    #[must_use]
    pub fn to_system_time(self) -> Option<SystemTime> {
        let offset = Duration::from_millis(self.0.unsigned_abs());
        if self.0 >= 0 {
            SystemTime::UNIX_EPOCH.checked_add(offset)
        } else {
            SystemTime::UNIX_EPOCH.checked_sub(offset)
        }
    }
}

/// How long an access waits for an answer: at most [`MAX_DEADLINE`], in
/// whole milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct Deadline(Duration);

impl Deadline {
    /// Check and wrap `duration`. Pent drops a fraction of a millisecond.
    ///
    /// # Errors
    /// Returns an error if `duration` is longer than [`MAX_DEADLINE`].
    pub fn new(duration: Duration) -> Result<Self, DeadlineTooLong> {
        let millis = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        Self::try_from(millis)
    }

    /// The deadline.
    #[must_use]
    pub const fn duration(self) -> Duration {
        self.0
    }
}

impl TryFrom<u64> for Deadline {
    type Error = DeadlineTooLong;

    fn try_from(millis: u64) -> Result<Self, Self::Error> {
        let duration = Duration::from_millis(millis);
        if duration > MAX_DEADLINE {
            return Err(DeadlineTooLong(millis));
        }
        Ok(Self(duration))
    }
}

impl From<Deadline> for u64 {
    fn from(deadline: Deadline) -> Self {
        // The limit is 600,000 ms, so the value fits.
        u64::try_from(deadline.0.as_millis()).unwrap_or(u64::MAX)
    }
}
