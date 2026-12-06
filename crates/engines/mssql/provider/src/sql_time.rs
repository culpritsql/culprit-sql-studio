pub(crate) use culprit_mssql_knowledge::sql_time::{utc_local_iso, utc_offset_iso, utc_offset_precise_iso};

/// SQL Server's datetime identities are local native values, not UTC instants. Preserve ticks without inventing a zone.
pub(crate) fn native_time(value: &str) -> culprit_model::Result<String> {
    use chrono::Timelike;
    let value = chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f")
        .map_err(|_| crate::read::invalid_data())?;
    const NANOS_PER_NATIVE_TICK: u32 = 100;
    if !value.nanosecond().is_multiple_of(NANOS_PER_NATIVE_TICK) {
        return Err(crate::read::invalid_data());
    }
    Ok(format!("{}.{:07}", value.format("%Y-%m-%dT%H:%M:%S"), value.nanosecond() / NANOS_PER_NATIVE_TICK))
}

/// Compare the same native precision captured by `CAST(... AS datetime2)`. Parsing the canonical
/// seven-digit identity as datetime can fail, and rounding it can accept a different native identity.
pub(crate) fn native_time_matches(column: &str, parameter: &str) -> String {
    format!("CAST({column} AS datetime2(7))=CONVERT(datetime2(7),{parameter},126)")
}
