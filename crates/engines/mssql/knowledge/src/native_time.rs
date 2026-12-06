//! SQL Server clocks without offsets supply lower bounds on elapsed days.

/// Worst-case positive local-to-UTC timezone offset on Earth (UTC+14, Line Islands).
/// Subtracting 14 hours when comparing an offset-free local engine timestamp against a UTC observation clock
/// guarantees unknown server timezones never exaggerate backup or `DBCC CHECKDB` age across check thresholds.
const MAX_LOCAL_AHEAD_OF_UTC_SECS: i64 = 14 * 3_600;

/// Conservative lower-bound age in days for an offset-free SQL Server timestamp (`YYYY-MM-DDTHH:MM:SS[.fff]`)
/// relative to a canonical RFC3339 UTC observation timestamp. Sentinel dates (`1900-01-01`, `1753-01-01`,
/// `0001-01-01`) return `None`.
pub(crate) fn conservative_offset_free_age_days(without_offset: &str, observed_utc: &str) -> Option<f64> {
    let trimmed = without_offset.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("1900-01-01")
        || trimmed.starts_with("1753-01-01")
        || trimmed.starts_with("0001-01-01")
    {
        return None;
    }
    let observed = chrono::DateTime::parse_from_rfc3339(observed_utc).ok()?.with_timezone(&chrono::Utc);
    let naive = chrono::NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S%.f")
        .or_else(|_| chrono::NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S%.f"))
        .ok()?;
    let raw_secs = observed.naive_utc().signed_duration_since(naive).num_seconds();
    if raw_secs < -MAX_LOCAL_AHEAD_OF_UTC_SECS {
        return None;
    }
    let conservative_secs = (raw_secs - MAX_LOCAL_AHEAD_OF_UTC_SECS).max(0);
    Some((conservative_secs as f64) / 86_400.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conservative_age_subtracts_max_positive_timezone_and_rejects_sentinels() {
        assert_eq!(conservative_offset_free_age_days("1900-01-01T00:00:00", "2026-03-20T12:00:00Z"), None);
        // 15 days 0h nominal minus 14h conservative timezone allowance = 14.4166... days (> 14.0).
        let age = conservative_offset_free_age_days("2026-03-05T12:00:00", "2026-03-20T12:00:00Z").unwrap();
        assert!((age - (15.0 - 14.0 / 24.0)).abs() < 1e-6);
    }
}
