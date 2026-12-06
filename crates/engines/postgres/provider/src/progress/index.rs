//! The existing explicit index-progress query serves live display and retained capture with one decoder.
use super::selected;
use crate::{native, rows::Row};
use culprit_model::{ActivityKey, Result};
use culprit_postgres_knowledge::{
    family::maintenance_command::MaintenanceCommand,
    maintenance_progress::{
        PostgresIndexBuildProgress, PostgresMaintenanceProgressObservation, PostgresMaintenanceWork,
    },
};
use culprit_protocol::CollectionBudget;

pub(super) const SOURCE: &str = "pg_stat_progress_create_index";

pub(super) fn sql(database_oid: &str, actor: &ActivityKey) -> Result<String> {
    selected::sql(
        SOURCE,
        "p.phase,p.index_relid::text AS index_oid,p.command,p.blocks_total::text AS blocks_total,p.blocks_done::text AS blocks_done,\
         p.tuples_total::text AS tuples_total,p.tuples_done::text AS tuples_done,\
         p.lockers_total::text AS lockers_total,p.lockers_done::text AS lockers_done,p.current_locker_pid::text AS current_locker_pid",
        database_oid,
        actor,
    )
}

pub(super) fn decode(
    row: &Row,
    database_oid: &str,
    expected: &ActivityKey,
) -> Result<PostgresMaintenanceProgressObservation> {
    let command = MaintenanceCommand::from_native(&native::text(row, "command")?).ok_or_else(native::invalid)?;
    if !matches!(
        command,
        MaintenanceCommand::CreateIndex
            | MaintenanceCommand::CreateIndexConcurrently
            | MaintenanceCommand::Reindex
            | MaintenanceCommand::ReindexConcurrently
    ) {
        return Err(native::invalid());
    }
    selected::observation(
        row,
        database_oid,
        expected,
        command,
        Some(native::text(row, "index_oid")?),
        PostgresMaintenanceWork::IndexBuild {
            progress: Box::new(PostgresIndexBuildProgress {
                blocks_total: row.unsigned_text("blocks_total")?,
                blocks_done: row.unsigned_text("blocks_done")?,
                tuples_total: row.unsigned_text("tuples_total")?,
                tuples_done: row.unsigned_text("tuples_done")?,
                lockers_total: row.unsigned_text("lockers_total")?,
                lockers_done: row.unsigned_text("lockers_done")?,
                current_locker_pid: row.unsigned_text("current_locker_pid")?,
            }),
        },
    )
}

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
    let rows = match reader.query(&sql(database_oid, actor)?, 2).await {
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

#[cfg(test)]
mod tests;
