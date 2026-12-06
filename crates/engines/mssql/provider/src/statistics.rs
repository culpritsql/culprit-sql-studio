//! The same native statistics rows feed app maintenance checks and background observations.
use crate::read::{NativeRead, Parameter, ReadError, optional_text};
use culprit_model::{Result, catalog::StatisticsInfo};
use culprit_mssql_knowledge::catalog::statistics::MssqlStatisticsSnapshot;
use culprit_protocol::CollectionStop;

const APPLICATION_STATISTICS: usize = 10_000;
pub(crate) use culprit_mssql_knowledge::catalog::sql::CATALOG_CHANGED;

pub(crate) fn select_sql() -> String {
    culprit_mssql_knowledge::catalog::sql::statistics(&crate::sql_time::utc_local_iso("sp.last_updated"))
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
        let native = MssqlStatisticsSnapshot::decode(row)?;
        properties_complete &= native.properties_available;
        statistics.push(native.into_statistics_info(optional_text(row, "display_updated_at")?));
    }
    Ok(StatisticsRead { statistics, properties_complete })
}
#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(crate) mod fixture;
#[cfg(test)]
pub(crate) mod tests;
