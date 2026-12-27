//! Controller replay metadata is sealed in the same journal transaction as the original.
use super::{repository as capture_journal, *};
use crate::outbox::CAPTURE_ACCOUNTING;
use capture_journal::encode;
use culprit_model::{CaptureIdentity, CaptureRevision};
use culprit_protocol::DiagnosticCaptureRef;
mod cases;
pub use cases::{
    CaseStep, LaterRead, WaitingCase, add_later_read, answers_since, cases_to_compare, closed_case, compared,
    discard_later_read, follow_cases, is_owed, next_later_read,
};
mod checkpoint;
pub use checkpoint::{CheckpointPage, checkpoint_keys, checkpoint_page, replace_checkpoint, saved_checkpoint};
mod history;
mod hours;
mod retirement;
mod seen_waits;
pub use history::*;
pub use hours::*;
pub use retirement::*;
pub use seen_waits::{save_seen_waits, seen_waits_for, seen_waits_in};
mod inputs;
mod steps;
pub use inputs::*;
pub const MAX_CHECKPOINT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_UPDATE_BYTES: usize = 2 * MAX_CHECKPOINT_BYTES;
/// The budget of the capture that a diagnosis is written to.
pub const MAX_DIAGNOSIS_BYTES: usize = 16 * 1024 * 1024;
/// Room kept for the earlier incidents that one diagnosis continues. Most need a few kilobytes.
pub const MAX_HISTORY_BYTES: usize = 16 * 1024 * 1024;

pub use steps::*;

/// Request and file bytes belong to the capture. These independent controller payloads can
/// survive eviction of those files. SQLite measures their UTF-8 bytes without loading each body.
pub fn charged_bytes(conn: &JournalRead<'_>) -> Result<u64> {
    let payloads: i64 = conn
        .db()
        .query_row(
            "SELECT
           (SELECT coalesce(sum(octet_length(checkpoint_json)+octet_length(capture_json)+octet_length(checksum)),0) FROM diagnostic_heads)
          +(SELECT coalesce(sum(coalesce(octet_length(update_json),0)+coalesce(octet_length(result_json),0)),0)
            FROM diagnostic_steps)
          +(SELECT coalesce(sum(octet_length(history)+octet_length(recorded)),0) FROM diagnostic_hours)
          +(SELECT coalesce(sum(octet_length(episode)),0) FROM diagnostic_cases)
          +(SELECT coalesce(sum(octet_length(page)+octet_length(waited_for)),0) FROM diagnostic_seen_waits)",
            [],
            |row| row.get(0),
        )
        .map_err(failed_here!())?;
    input_bytes(conn)?
        .checked_add(capture_journal::bytes_from_sql(payloads)?)
        .ok_or_else(|| locate_error!(problem(OutboxProblem::Capacity)))
}

pub fn input_bytes(conn: &JournalRead<'_>) -> Result<u64> {
    let value: i64 = conn.db()
        .query_row("SELECT (SELECT coalesce(sum(charged_bytes),0) FROM diagnostic_inputs)+(SELECT coalesce(sum(charged_bytes),0) FROM diagnostic_original_groups)", [], |row| row.get(0))
        .map_err(failed_here!())?;
    capture_journal::bytes_from_sql(value)
}

fn input_metadata_charge(
    parent: &str,
    source: &str,
    connection: &str,
    investigation: Option<&str>,
    local_manifest_bytes: u64,
) -> Result<u64> {
    let fields = [parent, source, connection, investigation.unwrap_or_default()];
    fields
        .into_iter()
        .map(|field| field.len() as u64)
        .chain([local_manifest_bytes])
        .try_fold(CAPTURE_ACCOUNTING, |bytes, length| {
            bytes.checked_add(length).ok_or_else(|| locate_error!(problem(OutboxProblem::Capacity)))
        })
}

pub(crate) const SCHEMA: &str = "
CREATE TABLE diagnostic_inputs(observation_id TEXT PRIMARY KEY,controller_version INTEGER NOT NULL,parent_json TEXT NOT NULL,source_json TEXT NOT NULL,connection TEXT NOT NULL,acknowledged INTEGER NOT NULL CHECK(acknowledged IN(0,1)),restored_json TEXT,charged_bytes INTEGER NOT NULL CHECK(charged_bytes>=0),restored_sha TEXT,evidence_only INTEGER NOT NULL DEFAULT 0 CHECK(evidence_only IN(0,1)),lineage_json TEXT,original_history_json TEXT,local_manifest BLOB,broken_rule TEXT,opened INTEGER NOT NULL DEFAULT 0 CHECK(opened IN(0,1)));
CREATE INDEX diagnostic_input_waiting ON diagnostic_inputs(controller_version,connection) WHERE acknowledged=0;
CREATE INDEX diagnostic_input_opening ON diagnostic_inputs(connection) WHERE acknowledged=0 OR opened=1;
CREATE TABLE diagnostic_heads(controller_key TEXT PRIMARY KEY,controller_version INTEGER NOT NULL,observation_id TEXT NOT NULL,checkpoint_json TEXT NOT NULL,capture_json TEXT NOT NULL,checksum TEXT NOT NULL);
CREATE TABLE diagnostic_original_groups(group_key TEXT PRIMARY KEY,observation_id TEXT NOT NULL,row_ordinal INTEGER NOT NULL CHECK(row_ordinal>=0),charged_bytes INTEGER NOT NULL CHECK(charged_bytes>=0));
CREATE TABLE diagnostic_steps(observation_id TEXT PRIMARY KEY,input_id TEXT NOT NULL,controller_key TEXT NOT NULL,expected_head TEXT,step_id TEXT NOT NULL,update_json TEXT,update_digest TEXT NOT NULL,result_json TEXT,archived INTEGER NOT NULL DEFAULT 0 CHECK(archived IN(0,1)),UNIQUE(input_id,step_id));
CREATE TABLE diagnostic_hours(number INTEGER PRIMARY KEY AUTOINCREMENT,observation_id TEXT NOT NULL,history TEXT NOT NULL,recorded TEXT NOT NULL,UNIQUE(observation_id,history));
CREATE TABLE diagnostic_cases(incident TEXT PRIMARY KEY,controller_key TEXT NOT NULL,changed_at INTEGER NOT NULL,revision INTEGER NOT NULL,news_in TEXT NOT NULL,episode TEXT,compared INTEGER NOT NULL DEFAULT 0,server TEXT);
CREATE INDEX diagnostic_cases_of ON diagnostic_cases(controller_key);
CREATE TABLE diagnostic_later_reads(number INTEGER PRIMARY KEY AUTOINCREMENT,observation_id TEXT NOT NULL UNIQUE,controller_key TEXT NOT NULL,added_at INTEGER NOT NULL);
CREATE TABLE diagnostic_seen_waits(controller_key TEXT NOT NULL,hour INTEGER NOT NULL,waited_for TEXT NOT NULL,longest INTEGER NOT NULL,page TEXT NOT NULL,PRIMARY KEY(controller_key,hour,waited_for));
CREATE INDEX diagnostic_later_reads_of ON diagnostic_later_reads(controller_key,number);
";
