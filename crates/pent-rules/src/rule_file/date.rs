//! The date of a comment of a rule file, and of a question: a date in UTC
//! with whole seconds.
//!
//! The functions use the algorithms of Howard Hinnant ("chrono-Compatible
//! Low-Level Date Algorithms"). The years stay from 1970 to 9999, so the
//! arithmetic on `i64` cannot overflow.

use std::time::SystemTime;

use toml::value::{Date, Datetime, Offset, Time};

/// The last second that a TOML date can hold: 9999-12-31T23:59:59Z.
const MAX_SECS: u64 = 253_402_300_799;

/// The number of seconds in a day.
const DAY_SECS: u64 = 86_400;

/// The date in UTC of `time` as the rule file writes it, for example
/// `2026-11-22T12:00:00Z`. Returns `None` for a time before 1970 or after
/// the year 9999.
#[must_use]
pub fn format_date(time: SystemTime) -> Option<String> {
    to_datetime(time).map(|date| date.to_string())
}

/// The date in UTC of `time`, in whole seconds, or `None` out of the
/// range.
fn to_datetime(time: SystemTime) -> Option<Datetime> {
    let secs = time.duration_since(SystemTime::UNIX_EPOCH).ok()?.as_secs();
    if secs > MAX_SECS {
        return None;
    }
    let days = i64::try_from(secs / DAY_SECS).ok()?;
    let rest = secs % DAY_SECS;
    let (year, month, day) = civil_from_days(days);
    let narrow = |v: u64| u8::try_from(v).ok();
    Some(Datetime {
        date: Some(Date {
            year: u16::try_from(year).ok()?,
            month,
            day,
        }),
        time: Some(Time {
            hour: narrow(rest / 3600)?,
            minute: narrow(rest % 3600 / 60)?,
            second: narrow(rest % 60)?,
            nanosecond: 0,
        }),
        offset: Some(Offset::Z),
    })
}

/// The date of the day `days` after 1970-01-01.
fn civil_from_days(days: i64) -> (i64, u8, u8) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    // The day is from 1 to 31 and the month from 1 to 12, so they fit.
    let narrow = |v: i64| u8::try_from(v).unwrap_or(0);
    (year, narrow(month), narrow(day))
}
