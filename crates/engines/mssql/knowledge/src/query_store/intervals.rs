//! Native Query Store half-open interval identity, independent of paging.
use crate::row::{NativeRow, integer, invalid_data, text};
use culprit_model::{Result, UtcInstant, parse_utc_instant};

const COLUMNS: &str = "runtime_stats_interval_id AS id, CONVERT(varchar(40),start_time,127) AS starts, CONVERT(varchar(40),end_time,127) AS ends";
pub const CLOCK: &str = "SELECT CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS observed_at, (SELECT CONVERT(varchar(40),MIN(start_time),127) FROM sys.query_store_runtime_stats_interval) AS metadata_from OPTION(MAXDOP 1)";

/// `more` are columns that only one of the reads needs, each with a comma before it.
pub fn select(more: &str, predicate: &str) -> String {
    format!(
        "SELECT TOP (@P1) {COLUMNS}{more} FROM sys.query_store_runtime_stats_interval i WHERE {predicate} ORDER BY end_time,runtime_stats_interval_id OPTION(MAXDOP 1)"
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interval {
    pub id: i64,
    pub from: UtcInstant,
    pub until: UtcInstant,
}

pub fn decode(row: &NativeRow) -> Result<Interval> {
    let id = integer(row, "id")?;
    let from = UtcInstant::parse(&text(row, "starts")?).map_err(|_| invalid_data())?;
    let until = UtcInstant::parse(&text(row, "ends")?).map_err(|_| invalid_data())?;
    if id == 0 || parse_utc_instant(from.as_str())? >= parse_utc_instant(until.as_str())? {
        return Err(invalid_data());
    }
    Ok(Interval { id, from, until })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::Val;

    #[test]
    fn exact_interval_requires_native_id_and_ordered_utc_endpoints() {
        let read = |id, from: &str, until: &str| {
            decode(&NativeRow::of(&[("id", id), ("starts", Val::Text(from.into())), ("ends", Val::Text(until.into()))]))
        };
        let from = "2026-01-01T10:00:00.1234567Z";
        let until = "2026-01-01T11:00:00.7654321Z";
        let interval = read(Val::Int(7), from, until).unwrap();
        assert_eq!((interval.id, interval.from.as_str(), interval.until.as_str()), (7, from, until));
        assert!(read(Val::Int(0), from, until).is_err());
        assert!(read(Val::Text("7".into()), from, until).is_err());
        assert!(read(Val::Int(7), until, from).is_err());
        assert!(read(Val::Int(7), "2026-01-01T10:00:00", until).is_err());
    }
}
