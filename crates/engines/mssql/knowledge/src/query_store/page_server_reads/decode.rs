use crate::row::{
    NativeRow, RowError, integer, invalid_data, optional_count, optional_counter, optional_nonnegative_number,
};
use culprit_model::{NativeIdentity, Result};
use culprit_mssql_portable::reports::page_reads::{
    PageServerReadAvailability as Availability, PageServerReadStatistics, PageServerReadSummary,
};

pub fn decode_availability(row: &NativeRow) -> Result<Availability> {
    match integer(row, "page_server_read_availability")? {
        0 => Ok(Availability::NotApplicable),
        1 => Ok(Availability::Available),
        2 => Ok(Availability::Unknown),
        3 => Ok(Availability::Unavailable),
        _ => Err(invalid_data()),
    }
}

pub fn decode(row: &NativeRow) -> Result<PageServerReadStatistics, RowError> {
    let pages = |name| optional_count(row, name).map(|pages| pages.map(|pages| pages.get().to_string()));
    let statistics = PageServerReadStatistics {
        availability: decode_availability(row)?,
        average_pages: optional_nonnegative_number(row, "avg_page_server_io_reads")?,
        last_pages: pages("last_page_server_io_reads")?,
        minimum_pages: pages("min_page_server_io_reads")?,
        maximum_pages: pages("max_page_server_io_reads")?,
        standard_deviation_pages: optional_nonnegative_number(row, "stdev_page_server_io_reads")?,
    };
    statistics.is_valid().then_some(statistics).ok_or_else(|| invalid_data().into())
}

pub fn decode_summary(
    row: &NativeRow,
    plan_id: &str,
    replica_group_id: Option<&str>,
    executions: u64,
) -> Result<PageServerReadSummary> {
    let statistics = Box::new(decode(row)?);
    let native_fragments = integer(row, "page_server_native_fragments")?;
    let summary = match native_fragments {
        1 => {
            let id = integer(row, "page_server_native_row")?;
            let interval = integer(row, "page_server_native_interval")?;
            let outcome = integer(row, "page_server_native_outcome")?;
            if id < 0 || interval < 0 || !(0..=u8::MAX as i64).contains(&outcome) {
                return Err(invalid_data());
            }
            let mut native = NativeIdentity::new(id.to_string())
                .qualified("plan_id", plan_id)
                .qualified("runtime_stats_interval_id", interval.to_string())
                .qualified("execution_type", outcome.to_string());
            if let Some(group) = replica_group_id {
                native = native.qualified("replica_group_id", group);
            }
            PageServerReadSummary::NativeFragment {
                native: Some(native),
                executions: executions.to_string(),
                statistics,
            }
        }
        2.. => {
            if optional_counter(row, "page_server_native_row")?.is_some()
                || optional_counter(row, "page_server_native_interval")?.is_some()
            {
                return Err(invalid_data());
            }
            PageServerReadSummary::Derived {
                native_fragments: native_fragments.to_string(),
                executions: executions.to_string(),
                execution_type: optional_counter(row, "page_server_native_outcome")?,
                statistics,
            }
        }
        _ => return Err(invalid_data()),
    };
    summary.is_valid().then_some(summary).ok_or_else(invalid_data)
}
