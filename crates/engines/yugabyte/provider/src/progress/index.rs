//! YSQL index progress is local to the issuing backend. Heap blocks and PostgreSQL lockers are not YSQL work.
use crate::{native, read::QueryRead};
use culprit_model::{ActivityKey, Result};
#[cfg(feature = "native-test-support")]
use culprit_pgwire::rows::Row;
pub(super) use culprit_yugabyte_knowledge::maintenance_progress::{
    INDEX_PROGRESS_SOURCE as SOURCE, YsqlMaintenanceProgressObservation, decode_index_progress,
    index_progress_sql as sql,
};
#[cfg(feature = "native-test-support")]
use culprit_yugabyte_knowledge::maintenance_progress::{YsqlIndexBuildProgress, decode_index_work};

pub(super) async fn read(
    reader: &mut impl QueryRead,
    database: u32,
    node: &str,
    actor: &ActivityKey,
) -> Result<Option<YsqlMaintenanceProgressObservation>> {
    let (query, params) = sql(database, node, actor)?;
    let rows = reader.query_array_rows(&query, culprit_pgwire_host::ArrayParameter::Text(params), 2).await?;
    if rows.len() > 1 {
        return Err(native::invalid());
    }
    rows.first().map(|row| decode_index_progress(row, database, node, actor)).transpose()
}

#[cfg(feature = "native-test-support")]
pub fn work(row: &Row) -> Result<YsqlIndexBuildProgress> {
    decode_index_work(row)
}
