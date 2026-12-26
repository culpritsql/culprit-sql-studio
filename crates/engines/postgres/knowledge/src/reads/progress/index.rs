//! Driver execution for index-progress reads; SQL and decoding live in Knowledge.
use crate::maintenance_progress::PostgresMaintenanceProgressObservation;
pub use crate::maintenance_progress::decode_index_progress as decode;
pub(super) use crate::maintenance_progress::{INDEX_PROGRESS_SOURCE as SOURCE, index_progress_sql as sql};
use crate::reads::native;
use culprit_model::{ActivityKey, Result};
use culprit_protocol::CollectionBudget;

/// How far the maintenance is that waits for a virtual transaction. `None` if this wait isn't one of maintenance.
pub(crate) async fn read_wait(
    reader: &mut impl culprit_protocol::text_query::MeteredQuery,
    database_oid: &str,
    original_database_oid: Option<&str>,
    actor: &ActivityKey,
    wait_type: Option<&str>,
    budget: &CollectionBudget,
) -> Result<Option<Box<PostgresMaintenanceProgressObservation>>> {
    if reader.queries() >= budget.max_queries
        || original_database_oid != Some(database_oid)
        || wait_type != Some("Lock: virtualxid")
    {
        return Ok(None);
    }
    let query = sql(database_oid, actor)?;
    let rows = reader
        .query_array_rows(&query.sql, culprit_protocol::text_query::ArrayParameter::Text(query.params), 2)
        .await?;
    match rows.as_slice() {
        [] => Ok(None),
        [row] => {
            let point = decode(row, database_oid, actor)?;
            Ok(point.postgres_index_wait().map(|_| Box::new(point)))
        }
        _ => Err(native::invalid()),
    }
}
