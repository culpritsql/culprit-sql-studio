//! The same native statistics rows feed app maintenance checks and background observations.
use crate::{
    read::{
        NativeRead, Parameter, ReadError, boolean, integer, invalid_data, optional_counter, optional_integer,
        optional_text, text,
    },
    value::Rec,
};
use culprit_core::{Result, StatisticsInfo, telemetry::*};

const APPLICATION_STATISTICS: usize = 10_000;
pub(crate) use culprit_mssql_knowledge::catalog::sql::CATALOG_CHANGED;

pub(crate) fn select_sql() -> String {
    culprit_mssql_knowledge::catalog::sql::statistics(&crate::sql_time::utc_local_iso("sp.last_updated"))
}

pub(crate) fn decode(row: &Rec) -> Result<MssqlStatisticsSnapshot> {
    let narrow = |field| integer(row, field)?.try_into().map_err(|_| invalid_data());
    let value = MssqlStatisticsSnapshot {
        table: culprit_mssql_knowledge::catalog::object_identity(row, "object_id", "created_without_offset")?,
        schema: text(row, "schema_name")?,
        table_name: text(row, "table_name")?,
        statistics_id: narrow("stats_id")?,
        name: text(row, "stats_name")?,
        auto_created: boolean(row, "auto_created")?,
        user_created: boolean(row, "user_created")?,
        no_recompute: boolean(row, "no_recompute")?,
        memory_optimized: boolean(row, "is_memory_optimized")?,
        properties_available: boolean(row, "properties_available")?,
        last_updated_without_offset: optional_text(row, "last_updated_without_offset")?,
        rows: optional_counter(row, "rows")?,
        rows_sampled: optional_counter(row, "rows_sampled")?,
        histogram_steps: optional_integer(row, "steps")?
            .map(|value| value.try_into().map_err(|_| invalid_data()))
            .transpose()?,
        unfiltered_rows: optional_counter(row, "unfiltered_rows")?,
        modifications: optional_counter(row, "modification_counter")?,
        modifications_reset: culprit_core::ResetMarker::Unknown,
    };
    if !value.is_valid() {
        return Err(invalid_data());
    }
    Ok(value)
}
pub(crate) struct StatisticsRead {
    pub statistics: Vec<StatisticsInfo>,
    pub properties_complete: bool,
}
pub(crate) async fn application<R: NativeRead>(reader: &mut R) -> Result<StatisticsRead> {
    let rows = reader
        .query(&select_sql(), vec![Parameter::Integer((APPLICATION_STATISTICS + 1) as i64)], APPLICATION_STATISTICS + 1)
        .await
        .map_err(ReadError::into_error)?;
    if rows.len() > APPLICATION_STATISTICS {
        return Err(CollectionStop::RowLimit.error());
    }
    let mut statistics = Vec::with_capacity(rows.len());
    let mut properties_complete = true;
    for row in &rows {
        let native = decode(row)?;
        properties_complete &= native.properties_available;
        statistics.push(native.into_statistics_info(optional_text(row, "display_updated_at")?));
    }
    Ok(StatisticsRead { statistics, properties_complete })
}
#[cfg(test)]
pub(crate) mod tests;
