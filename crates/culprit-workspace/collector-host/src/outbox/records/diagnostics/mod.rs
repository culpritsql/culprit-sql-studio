//! Controller replay metadata is sealed in the same journal transaction as the original.
use super::{repository as capture_journal, *};
use crate::outbox::CAPTURE_ACCOUNTING;
use capture_journal::encode;
use culprit_model::CaptureIdentity;
use culprit_protocol::{CheckpointEpisode, DiagnosticCaptureRef, DiagnosticCheckpoint, MAX_DIAGNOSTIC_EPISODES};
mod history;
mod retirement;
pub(crate) use history::*;
pub(crate) use retirement::*;
mod inputs;
mod steps;
pub(crate) use inputs::*;
pub(crate) const MAX_CHECKPOINT_BYTES: usize = 4 * 1024 * 1024;

pub(crate) use steps::*;

/// Live commits and cold recovery must atomically replace both copies of the active episode set.
pub(crate) fn replace_checkpoint<E: CheckpointEpisode + serde::Serialize>(
    tx: &CaptureTx<'_>,
    scope: &str,
    checkpoint: &DiagnosticCheckpoint<E>,
    revision: fn(&E) -> &str,
    receipt: &DiagnosticCaptureRef,
) -> Result<()> {
    if checkpoint.key()? != scope {
        return Err(locate_error!(integrity()));
    }
    tx.db().execute(
        "INSERT INTO diagnostic_heads VALUES(?1,?2,?3,?4,?5)
         ON CONFLICT(controller_key) DO UPDATE SET controller_version=excluded.controller_version,
           observation_id=excluded.observation_id,checkpoint_json=excluded.checkpoint_json,capture_json=excluded.capture_json",
        params![scope, checkpoint.controller_version, receipt.capture.observation_id, encode(checkpoint)?, encode(receipt)?],
    )
    .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    tx.db()
        .execute("DELETE FROM diagnostic_episodes WHERE controller_key=?1", [scope])
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    for episode in &checkpoint.episodes {
        tx.db()
            .execute(
                "INSERT INTO diagnostic_episodes VALUES(?1,?2,?3,?4)",
                params![
                    scope,
                    episode.checkpoint_identity().ok_or_else(|| locate_error!(integrity()))?.0,
                    revision(episode),
                    encode(episode)?
                ],
            )
            .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    }
    Ok(())
}

pub(crate) fn episodes(conn: &JournalRead<'_>, scope: &str) -> Result<Vec<(String, String)>> {
    let mut query = conn
        .db()
        .prepare("SELECT episode_id,episode_json FROM diagnostic_episodes WHERE controller_key=?1 LIMIT ?2")
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let rows = query
        .query_map(params![scope, (MAX_DIAGNOSTIC_EPISODES + 1) as u32], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    rows.collect::<rusqlite::Result<_>>().map_err(|error| journal_failure(locate_error!(storage()), &error))
}
/// Request and file bytes belong to the capture. These independent controller payloads can
/// survive eviction of those files. SQLite measures their UTF-8 bytes without loading each body.
pub(crate) fn charged_bytes(conn: &JournalRead<'_>) -> Result<u64> {
    let payloads: i64 = conn
        .db()
        .query_row(
            "SELECT
           (SELECT coalesce(sum(octet_length(checkpoint_json)+octet_length(capture_json)),0) FROM diagnostic_heads)
          +(SELECT coalesce(sum(octet_length(episode_json)),0) FROM diagnostic_episodes)
          +(SELECT coalesce(sum(coalesce(octet_length(update_json),0)+coalesce(octet_length(result_json),0)),0)
            FROM diagnostic_steps)",
            [],
            |row| row.get(0),
        )
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    input_bytes(conn)?
        .checked_add(capture_journal::bytes_from_sql(payloads)?)
        .ok_or_else(|| locate_error!(problem(OutboxProblem::Capacity)))
}

pub(crate) fn input_bytes(conn: &JournalRead<'_>) -> Result<u64> {
    let value: i64 = conn.db()
        .query_row("SELECT (SELECT coalesce(sum(charged_bytes),0) FROM diagnostic_inputs)+(SELECT coalesce(sum(charged_bytes),0) FROM diagnostic_original_groups)", [], |row| row.get(0))
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    capture_journal::bytes_from_sql(value)
}

pub(crate) fn input_metadata_charge(
    parent: &str,
    source: &str,
    connection: &str,
    investigation: Option<&str>,
) -> Result<u64> {
    [parent.len(), source.len(), connection.len(), investigation.map_or(0, str::len)]
        .into_iter()
        .try_fold(CAPTURE_ACCOUNTING, |bytes, length| {
            bytes.checked_add(length as u64).ok_or_else(|| locate_error!(problem(OutboxProblem::Capacity)))
        })
}

pub(crate) const SCHEMA: &str = "
CREATE TABLE diagnostic_inputs(observation_id TEXT PRIMARY KEY,controller_version INTEGER NOT NULL,parent_json TEXT NOT NULL,source_json TEXT NOT NULL,connection TEXT NOT NULL,acknowledged INTEGER NOT NULL CHECK(acknowledged IN(0,1)),restored_json TEXT,charged_bytes INTEGER NOT NULL CHECK(charged_bytes>=0),restored_sha TEXT,evidence_only INTEGER NOT NULL DEFAULT 0 CHECK(evidence_only IN(0,1)),lineage_json TEXT,original_history_json TEXT);
CREATE TABLE diagnostic_heads(controller_key TEXT PRIMARY KEY,controller_version INTEGER NOT NULL,observation_id TEXT NOT NULL,checkpoint_json TEXT NOT NULL,capture_json TEXT NOT NULL);
CREATE TABLE diagnostic_original_groups(group_key TEXT PRIMARY KEY,observation_id TEXT NOT NULL,row_ordinal INTEGER NOT NULL CHECK(row_ordinal>=0),charged_bytes INTEGER NOT NULL CHECK(charged_bytes>=0));
CREATE TABLE diagnostic_episodes(controller_key TEXT NOT NULL,episode_id TEXT NOT NULL,revision TEXT NOT NULL,episode_json TEXT NOT NULL,PRIMARY KEY(controller_key,episode_id));
CREATE TABLE diagnostic_steps(observation_id TEXT PRIMARY KEY,input_id TEXT NOT NULL,controller_key TEXT NOT NULL,expected_head TEXT,step_id TEXT NOT NULL,update_json TEXT,update_digest TEXT NOT NULL,result_json TEXT,archived INTEGER NOT NULL DEFAULT 0 CHECK(archived IN(0,1)),UNIQUE(input_id,step_id));
";
