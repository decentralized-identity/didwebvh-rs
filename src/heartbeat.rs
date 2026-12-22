//! The did:webvh v2.0 `heartbeat` parameter (draft,
//! decentralized-identity/didwebvh PR #318): an ISO 8601 duration within
//! which the controller must publish a new log entry, or the DID is
//! deactivated.

use std::time::{Duration, SystemTime};

use crate::DIDWebVHError;

const SECS_PER_DAY: i64 = 86_400;

/// A parsed `heartbeat` duration. Components saturate, so any string the
/// grammar allows parses; a deadline too far away to represent is `None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Heartbeat {
    months: u64,
    days: u64,
    seconds: u64,
}

impl Heartbeat {
    /// Parses the RFC 3339 Appendix A duration grammar: `P7W`, `P1Y2M3D`,
    /// `P30DT12H`, `PT90M`. No component may be skipped (`P1Y3D`) and none may
    /// have a fraction. The duration must be longer than zero.
    pub(crate) fn parse(text: &str) -> Result<Self, DIDWebVHError> {
        let invalid = || {
            DIDWebVHError::parameter(
                "heartbeat",
                format!(
                    "{:?} is not an ISO 8601 duration longer than zero (for example P30D)",
                    text.chars().take(64).collect::<String>()
                ),
            )
        };
        let body = text.strip_prefix('P').ok_or_else(invalid)?;
        let (date, time) = match body.split_once('T') {
            Some((date, time)) => (date, Some(time)),
            None => (body, None),
        };
        let (date_units, date) = components(date).ok_or_else(invalid)?;
        let (time_units, time_values) = components(time.unwrap_or("")).ok_or_else(invalid)?;

        let date_ok = match date_units.as_str() {
            "" => time.is_some(),
            "W" => time.is_none(),
            "D" | "M" | "MD" | "Y" | "YM" | "YMD" => true,
            _ => false,
        };
        let time_ok = match time_units.as_str() {
            "" => time.is_none(),
            "H" | "HM" | "HMS" | "M" | "MS" | "S" => true,
            _ => false,
        };
        if !date_ok || !time_ok {
            return Err(invalid());
        }

        let mut parsed = Heartbeat {
            months: 0,
            days: 0,
            seconds: 0,
        };
        for (unit, n) in date_units.chars().zip(date) {
            match unit {
                'Y' => parsed.months = parsed.months.saturating_add(n.saturating_mul(12)),
                'M' => parsed.months = parsed.months.saturating_add(n),
                'W' => parsed.days = n.saturating_mul(7),
                _ => parsed.days = n,
            }
        }
        for (unit, n) in time_units.chars().zip(time_values) {
            let secs = match unit {
                'H' => n.saturating_mul(3600),
                'M' => n.saturating_mul(60),
                _ => n,
            };
            parsed.seconds = parsed.seconds.saturating_add(secs);
        }
        if parsed.months == 0 && parsed.days == 0 && parsed.seconds == 0 {
            return Err(invalid());
        }
        Ok(parsed)
    }

    /// When an entry stamped `from` runs out: years and months are added on
    /// the UTC calendar (clamped to the last day of a shorter month), then
    /// days, then the time part. `None` if that is beyond any date this
    /// platform can represent, so the deadline never comes.
    pub(crate) fn deadline(&self, from: SystemTime) -> Option<SystemTime> {
        let start = affinidi_time::unix_seconds(from);
        let (year, month, day) = civil_from_days(start.div_euclid(SECS_PER_DAY));
        let months = year
            .checked_mul(12)?
            .checked_add(month - 1)?
            .checked_add(i64::try_from(self.months).ok()?)?;
        let (year, month) = (months.div_euclid(12), months.rem_euclid(12) + 1);
        // Years beyond this overflow the day count below.
        if year > 1_000_000_000 {
            return None;
        }
        let end = days_from_civil(year, month, day.min(days_in_month(year, month)))
            .checked_add(i64::try_from(self.days).ok()?)?
            .checked_mul(SECS_PER_DAY)?
            .checked_add(start.rem_euclid(SECS_PER_DAY))?
            .checked_add(i64::try_from(self.seconds).ok()?)?;
        from.checked_add(Duration::from_secs(
            u64::try_from(end.checked_sub(start)?).ok()?,
        ))
    }
}

/// Splits `30D12H` into its unit letters and their numbers. `None` if a
/// number or a unit is missing.
fn components(mut text: &str) -> Option<(String, Vec<u64>)> {
    let mut units = String::new();
    let mut values = Vec::new();
    while !text.is_empty() {
        let digits = text.bytes().take_while(u8::is_ascii_digit).count();
        let unit = text[digits..].chars().next()?;
        if digits == 0 || !unit.is_ascii_uppercase() || units.len() == 3 {
            return None;
        }
        values.push(text[..digits].bytes().fold(0u64, |n, b| {
            n.saturating_mul(10).saturating_add(u64::from(b - b'0'))
        }));
        units.push(unit);
        text = &text[digits + 1..];
    }
    Some((units, values))
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date (month 1–12).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    // Count years from March, so the leap day is the last day of the year.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let year_of_era = y.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The inverse of [`days_from_civil`].
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = (shifted_month + 2) % 12 + 1;
    let year = era * 400 + year_of_era + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deadline(from: &str, heartbeat: &str) -> String {
        let from = affinidi_time::parse_rfc3339(from).unwrap();
        let end = Heartbeat::parse(heartbeat).unwrap().deadline(from).unwrap();
        affinidi_time::format_rfc3339(end).unwrap()
    }

    #[test]
    fn grammar() {
        for ok in [
            "P1W",
            "P30D",
            "P1M",
            "P1M2D",
            "P1Y",
            "P1Y2M",
            "P1Y2M3D",
            "P1DT1H",
            "PT1H",
            "PT1H2M",
            "PT1H2M3S",
            "PT90M",
            "PT1M1S",
            "PT5S",
            "P0DT1S",
            "P007D",
            "P99999999999999999999999Y",
        ] {
            Heartbeat::parse(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in [
            "",
            "P",
            "PT",
            "P1",
            "30D",
            "p30d",
            "P1Y3D",
            "PT1H3S",
            "P1WT1H",
            "P1W1D",
            "P1DT",
            "P1.5D",
            "P-1D",
            "+P1D",
            "P1D ",
            " P1D",
            "P1H",
            "PT1D",
            "P1D1M",
            "PT1S1M",
            "P0D",
            "PT0S",
            "P0Y0M0DT0H0M0S",
            "P1DT1HT1M",
            "P1é",
            "P１D",
        ] {
            assert!(Heartbeat::parse(bad).is_err(), "{bad:?} must be refused");
        }
    }

    /// The spec's example, and the other cases where a month is short.
    #[test]
    fn months_clamp_to_the_last_day() {
        assert_eq!(
            deadline("2025-01-31T09:00:00Z", "P1M"),
            "2025-02-28T09:00:00Z"
        );
        assert_eq!(
            deadline("2024-01-31T09:00:00Z", "P1M"),
            "2024-02-29T09:00:00Z"
        );
        assert_eq!(
            deadline("2024-02-29T00:00:00Z", "P1Y"),
            "2025-02-28T00:00:00Z"
        );
        assert_eq!(
            deadline("2025-12-31T23:59:59Z", "P2M"),
            "2026-02-28T23:59:59Z"
        );
    }

    /// Largest unit first: the month is added, and clamped, before the day.
    #[test]
    fn components_are_added_largest_first() {
        assert_eq!(
            deadline("2025-01-31T23:00:00Z", "P1M1DT2H"),
            "2025-03-02T01:00:00Z"
        );
        assert_eq!(
            deadline("2025-03-01T00:00:00Z", "P2W"),
            "2025-03-15T00:00:00Z"
        );
    }

    #[test]
    fn a_deadline_beyond_representable_time_never_comes() {
        let from = affinidi_time::parse_rfc3339("2025-01-01T00:00:00Z").unwrap();
        for h in [
            "P99999999999999999999Y",
            "P99999999999999999999D",
            "PT99999999999999999999S",
        ] {
            assert_eq!(Heartbeat::parse(h).unwrap().deadline(from), None, "{h}");
        }
    }

    #[test]
    fn civil_dates_round_trip() {
        for days in (-800_000..3_000_000).step_by(17) {
            let (y, m, d) = civil_from_days(days);
            assert!((1..=12).contains(&m) && (1..=days_in_month(y, m)).contains(&d));
            assert_eq!(days_from_civil(y, m, d), days);
        }
        assert_eq!(civil_from_days(0), (1970, 1, 1));
    }
}
