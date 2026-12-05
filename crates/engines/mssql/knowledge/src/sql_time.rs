//! SQL Server native time projections used across reads.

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
