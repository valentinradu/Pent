//! The dates of a rule file: a TOML date in UTC with whole seconds.
//!
//! The functions use the algorithms of Howard Hinnant ("chrono-Compatible
//! Low-Level Date Algorithms"). The years stay from 1970 to 9999, so the
//! arithmetic on `i64` cannot overflow.

use std::time::{Duration, SystemTime};

use toml::value::{Date, Datetime, Offset, Time};

use super::RuleFileError;

/// The last second that a TOML date can hold: 9999-12-31T23:59:59Z.
pub(super) const MAX_SECS: u64 = 253_402_300_799;

/// The number of seconds in a day.
const DAY_SECS: u64 = 86_400;

/// The date in UTC of `time` as the rule file writes it, for example
/// `2026-11-22T12:00:00Z`. Returns `None` for a time before 1970 or after
/// the year 9999.
#[must_use]
pub fn format_date(time: SystemTime) -> Option<String> {
    to_datetime(time).ok().map(|date| date.to_string())
}

/// The date in UTC of `time`, in whole seconds.
pub(super) fn to_datetime(time: SystemTime) -> Result<Datetime, RuleFileError> {
    let secs = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| RuleFileError::TimeOutOfRange)?
        .as_secs();
    if secs > MAX_SECS {
        return Err(RuleFileError::TimeOutOfRange);
    }
    let days = i64::try_from(secs / DAY_SECS).map_err(|_| RuleFileError::TimeOutOfRange)?;
    let rest = secs % DAY_SECS;
    let (year, month, day) = civil_from_days(days);
    let narrow = |v: u64| u8::try_from(v).map_err(|_| RuleFileError::TimeOutOfRange);
    Ok(Datetime {
        date: Some(Date {
            year: u16::try_from(year).map_err(|_| RuleFileError::TimeOutOfRange)?,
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

/// The time of a full TOML date with an offset, in whole seconds. Returns
/// `None` for a date that does not exist, a time before 1970 or after
/// [`MAX_SECS`] in UTC, or a value without a date, a time or an offset.
pub(super) fn from_datetime(dt: &Datetime) -> Option<SystemTime> {
    let date = dt.date?;
    let time = dt.time?;
    let offset_minutes = match dt.offset? {
        Offset::Z => 0,
        Offset::Custom { minutes } => i64::from(minutes),
    };
    let days = days_from_civil(i64::from(date.year), date.month, date.day);
    if civil_from_days(days) != (i64::from(date.year), date.month, date.day)
        || time.hour > 23
        || time.minute > 59
        || time.second > 60
    {
        return None;
    }
    let secs = days * 86_400
        + i64::from(time.hour) * 3600
        + i64::from(time.minute) * 60
        + i64::from(time.second)
        - offset_minutes * 60;
    let secs = u64::try_from(secs).ok().filter(|s| *s <= MAX_SECS)?;
    // The fraction of a second is dropped, as in `to_datetime`, so a load
    // and a save give the same rule.
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(secs))
}

/// The number of days from 1970-01-01 to the date.
pub(super) fn days_from_civil(year: i64, month: u8, day: u8) -> i64 {
    let (month, day) = (i64::from(month), i64::from(day));
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The date of the day `days` after 1970-01-01.
pub(super) fn civil_from_days(days: i64) -> (i64, u8, u8) {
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
