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
