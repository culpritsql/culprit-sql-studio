//! Queue changes and the corresponding schedule checkpoint share a transaction.
//! No blocking SQLite state escapes the journal's exclusive worker.
pub(super) mod cache;
use super::{
    Files, MAX_CHECKPOINT_BYTES, ScheduleDomain, ScheduleJournal, encode_state, state_failed, write_checkpoint,
};
use crate::{blocking_state::BlockingState, failure::journal_failure};
use culprit_model::{Error, Result, locate_error};
use culprit_protocol::{
    CollectionBudget, capture_digest,
    query_definitions::hydration::{
        BodyRead, BodyRequest, BodyVersion, DefinitionBody, DefinitionLookup, HistoryDefinitions, MissingBody,
    },
};
use rusqlite::{Connection, params};
use std::sync::Arc;

const MAX_KEY_BYTES: usize = 1024;
fn sql_count(value: usize) -> Result<u32> {
    u32::try_from(value).map_err(|_| locate_error!(state_failed()))
}

fn failed(error: rusqlite::Error) -> Error {
    journal_failure(locate_error!(state_failed()), &error)
}

pub(super) fn install(connection: &Connection) -> Result<()> {
    connection
        .execute_batch(
            "CREATE TABLE pending_definitions(
        job TEXT NOT NULL, ordinal INTEGER NOT NULL, version TEXT NOT NULL CHECK(length(version)<=1024),
        checksum TEXT NOT NULL, PRIMARY KEY(job,ordinal)) WITHOUT ROWID;",
        )
        .map_err(failed)?;
    cache::install(connection)
}

/// Definitions are kept apart by route, and begin with their job so that a job can drop all of its own.
fn scope(job: &str, route: &str) -> Result<String> {
    Ok(format!("{job}/{}", capture_digest(&(job, route))?))
}

/// Drop what this job still had to read and every definition that it kept.
pub(super) fn forget(connection: &Connection, job: &str) -> Result<()> {
    connection.execute("DELETE FROM pending_definitions WHERE job=?1", [job]).map_err(failed)?;
    cache::forget(connection, job)
}

struct Index<D: ScheduleDomain> {
    files: BlockingState<Files<D>>,
    scope: String,
}

#[async_trait::async_trait]
impl<D: ScheduleDomain> DefinitionLookup for Index<D> {
    async fn lookup(&self, versions: &[BodyVersion]) -> Result<Vec<Option<DefinitionBody>>> {
        self.files
            .run(|| {
                let scope = self.scope.clone();
                let versions = versions.to_vec();
                move |files| cache::lookup(&files.connection, &scope, &versions)
            })
            .await
    }
}

impl<D: ScheduleDomain> ScheduleJournal<D> {
    pub fn definition_index(&self, job: &str, route: &str) -> Result<HistoryDefinitions> {
        let scope = scope(job, route)?;
        Ok(HistoryDefinitions::new(Arc::new(Index { files: self.files.clone(), scope })))
    }

    pub async fn queue_definitions(
        &self,
        job: &str,
        checkpoint: &D::Checkpoint,
        misses: Vec<MissingBody>,
    ) -> Result<()> {
        let json = encode_state(checkpoint, MAX_CHECKPOINT_BYTES)?;
        self.files
            .run(|| {
                let job = job.to_owned();
                move |files| {
                    let tx = files.connection.transaction().map_err(failed)?;
                    tx.execute("DELETE FROM pending_definitions WHERE job=?1", [&job]).map_err(failed)?;
                    let mut insert =
                        tx.prepare_cached("INSERT INTO pending_definitions VALUES(?1,?2,?3,?4)").map_err(failed)?;
                    for (ordinal, miss) in misses.iter().enumerate() {
                        if !miss.version.is_valid() {
                            return Err(locate_error!(state_failed()));
                        }
                        let data = encode_state(&miss.version, MAX_KEY_BYTES)?;
                        let checksum = capture_digest(&(&job, ordinal, &data))?;
                        insert.execute(params![job, sql_count(ordinal)?, data, checksum]).map_err(failed)?;
                    }
                    drop(insert);
                    write_checkpoint(&tx, &job, &json)?;
                    tx.commit().map_err(failed)
                }
            })
            .await
    }

    pub async fn pending_definitions(
        &self,
        job: &str,
        offset: usize,
        budget: &CollectionBudget,
    ) -> Result<Vec<BodyVersion>> {
        self.files
            .run(|| {
                let job = job.to_owned();
                let budget = budget.clone();
                move |files| {
                    let mut versions = pending(&files.connection, &job, offset, budget.page_rows as usize)?;
                    let count = BodyRequest::batch_len(&versions, &budget);
                    if count == 0 {
                        return Err(locate_error!(state_failed()));
                    }
                    versions.truncate(count);
                    Ok(versions)
                }
            })
            .await
    }

    /// Reject a stale worker even if its capture is otherwise valid. The head it read must still own the queue.
    pub async fn settle_definitions(
        &self,
        job: &str,
        route: &str,
        offset: usize,
        checkpoint: &D::Checkpoint,
        results: Vec<BodyRead>,
    ) -> Result<()> {
        let json = encode_state(checkpoint, MAX_CHECKPOINT_BYTES)?;
        let scope = scope(job, route)?;
        self.files
            .run(|| {
                let job = job.to_owned();
                move |files| {
                    let tx = files.connection.transaction().map_err(failed)?;
                    let expected = pending(&tx, &job, offset, results.len())?;
                    if results.is_empty()
                        || expected.len() != results.len()
                        || results.iter().zip(&expected).any(|(result, key)| !result.matches(key))
                    {
                        return Err(locate_error!(state_failed()));
                    }
                    cache::store(&tx, &scope, results)?;
                    let removed = tx
                        .execute(
                            "DELETE FROM pending_definitions WHERE job=?1 AND ordinal<?2",
                            params![job, sql_count(offset + expected.len())?],
                        )
                        .map_err(failed)?;
                    if removed != expected.len() {
                        return Err(locate_error!(state_failed()));
                    }
                    write_checkpoint(&tx, &job, &json)?;
                    tx.commit().map_err(failed)
                }
            })
            .await
    }
}

fn pending(connection: &Connection, job: &str, offset: usize, limit: usize) -> Result<Vec<BodyVersion>> {
    let mut statement = connection
        .prepare_cached(
            "SELECT ordinal,version,checksum FROM pending_definitions WHERE job=?1 ORDER BY ordinal LIMIT ?2",
        )
        .map_err(failed)?;
    let mut rows = statement.query(params![job, sql_count(limit)?]).map_err(failed)?;
    let mut versions = Vec::new();
    while let Some(row) = rows.next().map_err(failed)? {
        let ordinal = row.get::<_, u32>(0).map_err(failed)? as usize;
        let data: String = row.get(1).map_err(failed)?;
        let checksum: String = row.get(2).map_err(failed)?;
        if Some(ordinal) != offset.checked_add(versions.len())
            || data.len() > MAX_KEY_BYTES
            || capture_digest(&(job, ordinal, &data))? != checksum
        {
            return Err(locate_error!(state_failed()));
        }
        let version: BodyVersion = serde_json::from_str(&data).map_err(|_| locate_error!(state_failed()))?;
        if !version.is_valid() {
            return Err(locate_error!(state_failed()));
        }
        versions.push(version);
    }
    Ok(versions)
}
