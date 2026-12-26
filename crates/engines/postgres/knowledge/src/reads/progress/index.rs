//! Driver execution for index-progress reads; SQL and decoding live in Knowledge.
use crate::maintenance_progress::PostgresMaintenanceProgressObservation;
pub use crate::maintenance_progress::decode_index_progress as decode;
pub(super) use crate::maintenance_progress::{INDEX_PROGRESS_SOURCE as SOURCE, index_progress_sql as sql};
use crate::reads::native;
use culprit_model::{ActivityKey, Result};
use culprit_protocol::CollectionBudget;

/// Maintenance waits for the virtual transactions of others, and only its own database shows how far it is.
pub(crate) fn can_be_maintenance(database_oid: &str, original_database_oid: Option<&str>, wait: Option<&str>) -> bool {
    original_database_oid == Some(database_oid) && wait == Some("Lock: virtualxid")
}

/// How far the maintenance is that waits for a virtual transaction. `None` if this wait isn't one of maintenance.
pub(crate) async fn read_wait(
    reader: &mut impl culprit_protocol::text_query::MeteredQuery,
    database_oid: &str,
    actor: &ActivityKey,
    budget: &CollectionBudget,
) -> Result<Option<Box<PostgresMaintenanceProgressObservation>>> {
    if reader.queries() >= budget.max_queries {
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

#[cfg(test)]
mod tests {
    #[test]
    fn only_a_wait_for_a_virtual_transaction_in_its_own_database_can_be_maintenance() {
        const VIRTUAL: Option<&str> = Some("Lock: virtualxid");
        for (original, wait, expected) in [
            (Some("16384"), VIRTUAL, true),
            (Some("5"), VIRTUAL, false),
            (None, VIRTUAL, false),
            (Some("16384"), Some("Lock: relation"), false),
            (Some("16384"), None, false),
        ] {
            assert_eq!(super::can_be_maintenance("16384", original, wait), expected, "{original:?} {wait:?}");
        }
    }
}
