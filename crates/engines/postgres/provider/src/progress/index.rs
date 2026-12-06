//! Driver execution for index-progress reads; SQL and decoding live in Knowledge.
use crate::native;
use culprit_model::{ActivityKey, Result};
use culprit_postgres_knowledge::maintenance_progress::PostgresMaintenanceProgressObservation;
pub use culprit_postgres_knowledge::maintenance_progress::decode_index_progress as decode;
pub(super) use culprit_postgres_knowledge::maintenance_progress::{
    INDEX_PROGRESS_SOURCE as SOURCE, index_progress_sql as sql,
};
use culprit_protocol::CollectionBudget;

/// Inspect only a selected virtual-transaction locker wait. Permission or version limitations leave
/// the independently observed blocker graph usable. Cancellation and source changes propagate.
pub(crate) async fn read_wait(
    reader: &mut impl crate::read::NativeRead,
    database_oid: &str,
    original_database_oid: Option<&str>,
    actor: &ActivityKey,
    wait_type: Option<&str>,
    budget: &CollectionBudget,
) -> Result<Option<Box<PostgresMaintenanceProgressObservation>>> {
    // Reserve one query for the probe and two for final database and member verification.
    const REQUIRED_QUERIES: u32 = 3;
    if budget.max_queries.saturating_sub(reader.queries()) < REQUIRED_QUERIES
        || original_database_oid != Some(database_oid)
        || wait_type != Some("Lock: virtualxid")
    {
        return Ok(None);
    }
    let query = sql(database_oid, actor)?;
    let rows =
        match reader.query_array_rows(&query.sql, culprit_pgwire_host::ArrayParameter::Text(query.params), 2).await {
            Ok(rows) => rows,
            Err(error) if super::reader::optional(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
    match rows.as_slice() {
        [] => Ok(None),
        [row] => {
            let point = decode(row, database_oid, actor)?;
            Ok(point.postgres_index_wait().map(|_| Box::new(point)))
        }
        _ => Err(native::invalid()),
    }
}
