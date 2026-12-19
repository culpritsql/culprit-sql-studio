//! SQL Server native time projections used across reads.

use crate::{row::invalid_data, sql_parameter::SqlParameter};
use chrono::{DateTime, Datelike, NaiveDateTime, TimeDelta, Timelike, Utc};

const NANOS_PER_NATIVE_TICK: u32 = 100;

/// Compare a SQL Server datetime2(7) or datetimeoffset(7) column to an admitted UTC instant.
/// Only bound parameters use this projection. Receipts and cursors retain their original clocks.
#[derive(Clone, Copy)]
pub(crate) enum UtcPredicate {
    AtOrAfter,
    Before,
    After,
    AtOrBefore,
    Equal,
}

impl UtcPredicate {
    pub(crate) fn text_parameter(self, instant: &str) -> culprit_model::Result<SqlParameter> {
        self.parameter(culprit_model::parse_utc_instant(instant)?)
    }

    pub(crate) fn parameter(self, instant: DateTime<Utc>) -> culprit_model::Result<SqlParameter> {
        let nanos = instant.timestamp_subsec_nanos();
        if nanos >= 1_000_000_000 || !(1..=9999).contains(&instant.year()) {
            return Err(invalid_data());
        }
        // On the native tick grid, >= and < keep their meaning at the ceiling. The opposite
        // pair uses the floor. An exact identity between ticks cannot name a native row.
        let adjustment = match (self, nanos % NANOS_PER_NATIVE_TICK) {
            (_, 0) => 0,
            (Self::AtOrAfter | Self::Before, remainder) => i64::from(NANOS_PER_NATIVE_TICK - remainder),
            (Self::After | Self::AtOrBefore, remainder) => -i64::from(remainder),
            (Self::Equal, _) => return Err(invalid_data()),
        };
        let tick = instant.checked_add_signed(TimeDelta::nanoseconds(adjustment)).ok_or_else(invalid_data)?;
        if tick.year() > 9999 {
            return Err(invalid_data());
        }
        Ok(SqlParameter::Text(format!("{}Z", native_tick_text(tick.naive_utc())?)))
    }
}

/// Converts a datetimeoffset expression to second-precision UTC ISO 8601 that every JS engine parses.
pub fn utc_offset_iso(expr: &str) -> String {
    format!("CONVERT(varchar(19), {}, 126) + 'Z'", utc_second(expr))
}

/// Native datetimeoffset precision for telemetry; do not round evidence to display seconds.
pub fn utc_offset_precise_iso(expr: &str) -> String {
    format!("CONVERT(varchar(40), SWITCHOFFSET({expr}, '+00:00'), 127)")
}

/// A datetimeoffset expression in UTC, rounded to the second (as a cast to `datetime2(0)` rounds).
pub fn utc_second(expr: &str) -> String {
    format!("CAST(SWITCHOFFSET({expr}, '+00:00') AS datetime2(0))")
}

/// Converts a server-local datetime expression to second-precision UTC ISO 8601.
pub fn utc_local_iso(expr: &str) -> String {
    format!(
        "CONVERT(varchar(19), CAST(DATEADD(minute, DATEDIFF(minute, GETDATE(), GETUTCDATE()), {expr}) AS datetime2(0)), 126) + 'Z'"
    )
}

/// Canonical seven-digit native datetime2; the result never gains a UTC offset.
pub(crate) fn normalize_native_clock(value: &str, minimum_year: &str) -> culprit_model::Result<String> {
    if !crate::authority::native_datetime(value, minimum_year, 7) {
        return Err(crate::row::invalid_data());
    }
    let mut clock = value.to_owned();
    if clock.len() == 19 {
        clock.push('.');
    }
    clock.extend(std::iter::repeat_n('0', 27 - clock.len()));
    Ok(clock)
}

/// Native datetime in the catalog's millisecond format. The parsed clock only establishes the CHECKDB sentinel.
pub(crate) fn catalog_clock_is_checkdb_sentinel(value: &str) -> Option<bool> {
    if !(19..=23).contains(&value.len())
        || !value.is_ascii()
        || value.get(..4).is_none_or(|year| year < "1753" || !year.bytes().all(|byte| byte.is_ascii_digit()))
        || !culprit_model::time::valid_local_time(value)
    {
        return None;
    }
    let time = culprit_model::parse_utc_instant(&format!("{value}Z")).ok()?;
    if time.timestamp_subsec_nanos() >= 1_000_000_000 {
        return None;
    }
    let sentinel = culprit_model::parse_utc_instant("1900-01-01T00:00:00Z").ok()?;
    Some(time == sentinel)
}

/// SQL Server's datetime identities are local native values, not UTC instants. Preserve ticks without inventing a zone.
pub fn native_time(value: &str) -> culprit_model::Result<String> {
    let value = NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f").map_err(|_| invalid_data())?;
    native_tick_text(value)
}

fn native_tick_text(value: NaiveDateTime) -> culprit_model::Result<String> {
    if !value.nanosecond().is_multiple_of(NANOS_PER_NATIVE_TICK) {
        return Err(invalid_data());
    }
    Ok(format!("{}.{:07}", value.format("%Y-%m-%dT%H:%M:%S"), value.nanosecond() / NANOS_PER_NATIVE_TICK))
}

/// Compare the same native precision captured by `CAST(... AS datetime2)`. Parsing the canonical
/// seven-digit identity as datetime can fail, and rounding it can accept a different native identity.
pub fn native_time_matches(column: &str, parameter: &str) -> String {
    format!("CAST({column} AS datetime2(7))=CONVERT(datetime2(7),{parameter},126)")
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::parse_utc_instant;

    #[test]
    fn native_tick_parameters_preserve_each_inequality_across_a_second_boundary() {
        let origin = parse_utc_instant("2026-01-01T23:59:59.999999900Z").unwrap();
        let at = |nanos| origin + TimeDelta::nanoseconds(nanos);
        for nanos in 0u32..=200 {
            let bound = at(i64::from(nanos));
            let parameter = |predicate: UtcPredicate| {
                let SqlParameter::Text(value) = predicate.parameter(bound).unwrap() else { panic!("UTC text") };
                assert_eq!(value.len(), 28);
                parse_utc_instant(&value).unwrap()
            };
            let lower = parameter(UtcPredicate::AtOrAfter);
            let upper = parameter(UtcPredicate::Before);
            let after = parameter(UtcPredicate::After);
            let through = parameter(UtcPredicate::AtOrBefore);
            for sample in [at(0), at(100), at(200)] {
                assert_eq!(sample >= lower, sample >= bound);
                assert_eq!(sample < upper, sample < bound);
                assert_eq!(sample > after, sample > bound);
                assert_eq!(sample <= through, sample <= bound);
            }
            if nanos.is_multiple_of(100) {
                assert_eq!(parameter(UtcPredicate::Equal), bound);
            } else {
                assert!(UtcPredicate::Equal.parameter(bound).is_err());
            }
        }
    }

    #[test]
    fn native_tick_conversion_refuses_out_of_range_dates_or_unrepresentable_clocks() {
        for clock in ["9999-12-31T23:59:59.999999901Z", "0000-01-01T00:00:00Z", "2016-12-31T23:59:60Z", "invalid"] {
            assert!(UtcPredicate::Before.text_parameter(clock).is_err(), "{clock}");
        }
        assert_eq!(
            UtcPredicate::AtOrBefore.text_parameter("9999-12-31T23:59:59.999999999Z").unwrap(),
            SqlParameter::Text("9999-12-31T23:59:59.9999999Z".into())
        );
    }
}
