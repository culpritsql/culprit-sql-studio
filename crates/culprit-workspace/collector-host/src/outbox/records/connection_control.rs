//! What a capture still owes about its connection attempt, and the output that tells it.
//! This store owns the `connection_*` columns. The capture's state and charge stay with the repository.
use super::*;
use crate::outbox::repository::{encode, pins};
use culprit_protocol::{OutboxCaptureState, SourceWorkState};

fn pin_owner(id: &str) -> String {
    format!("connection-control:{id}")
}
fn result_owner(id: &str) -> String {
    format!("{RESULT_OWNER}{id}")
}
const RESULT_OWNER: &str = "attempt:";

/// The original stays until its output is complete.
pub fn enroll(tx: &CaptureTx<'_>, id: &str, encoded: &str) -> Result<()> {
    tx.db()
        .execute("UPDATE captures SET connection_pending_json=?1 WHERE observation_id=?2", params![encoded, id])
        .map_err(failed_here!())?;
    pins::pin_new(tx, &pin_owner(id), id)
}

pub fn pending(conn: &JournalRead<'_>, id: &str) -> Result<Option<String>> {
    conn.db()
        .query_row("SELECT connection_pending_json FROM captures WHERE observation_id=?1", [id], |row| row.get(0))
        .map_err(failed_here!())
}

pub fn save_pending(tx: &CaptureTx<'_>, id: &str, encoded: &str) -> Result<()> {
    let updated = tx
        .db()
        .execute(
            "UPDATE captures SET connection_pending_json=?1 WHERE observation_id=?2 AND connection_pending_json IS NOT NULL",
            params![encoded, id],
        )
        .map_err(failed_here!())?;
    changed_one(updated)
}

/// Names the output while it is still being written, so that nothing removes the files it is about to describe.
pub fn allocate(tx: &CaptureTx<'_>, id: &str, output: &str, encoded: &str) -> Result<()> {
    save_pending(tx, id, encoded)?;
    let updated = tx
        .db()
        .execute(
            "UPDATE captures SET connection_output=?1 WHERE observation_id=?2 AND connection_output IS NULL",
            params![output, id],
        )
        .map_err(failed_here!())?;
    changed_one(updated)
}

fn changed_one(updated: usize) -> Result<()> {
    if updated != 1 {
        return Err(locate_error!(DeliveryProblem::Conflict.error()));
    }
    Ok(())
}

pub fn pending_count(conn: &JournalRead<'_>) -> Result<u32> {
    conn.db()
        .query_row("SELECT count(*) FROM captures WHERE connection_pending_json IS NOT NULL", [], |row| row.get(0))
        .map_err(failed_here!())
}

pub fn next(conn: &JournalRead<'_>) -> Result<Option<String>> {
    conn.db()
        .query_row(
            "SELECT observation_id FROM captures WHERE connection_pending_json IS NOT NULL AND state<>?1 ORDER BY epoch,sequence LIMIT 1",
            [encode(&OutboxCaptureState::Capturing)?],
            |row| row.get(0),
        )
        .optional()
        .map_err(failed_here!())
}

pub fn complete(tx: &CaptureTx<'_>, id: &str, output: &str) -> Result<()> {
    let updated = tx
        .db()
        .execute(
            "UPDATE captures SET connection_pending_json=NULL WHERE observation_id=?1 AND connection_pending_json IS NOT NULL AND connection_output=?2",
            params![id, output],
        )
        .map_err(failed_here!())?;
    changed_one(updated)?;
    pins::unpin_pair(tx, &pin_owner(id), id)
}

/// The capture tells its own story, so its attempt needs no record.
pub fn withdraw(tx: &CaptureTx<'_>, id: &str) -> Result<()> {
    let updated = tx
        .db()
        .execute(
            "UPDATE captures SET connection_pending_json=NULL WHERE observation_id=?1 AND connection_pending_json IS NOT NULL AND connection_output IS NULL",
            [id],
        )
        .map_err(failed_here!())?;
    changed_one(updated)?;
    pins::unpin_pair(tx, &pin_owner(id), id)?;
    release_result(tx, id)
}

/// The capture stays until the investigation that asked for it has written down the result.
pub fn hold_result(tx: &CaptureTx<'_>, id: &str) -> Result<()> {
    pins::pin_new(tx, &result_owner(id), id)
}
pub fn release_result(tx: &CaptureTx<'_>, id: &str) -> Result<()> {
    pins::unpin_owner(tx, &result_owner(id))
}
/// Nothing says what became of this failed read, so it counts as one that may still run. A finished one has a sealed
/// capture, which only a read that has ended can have, and stays as it is. True if the read is in doubt now.
pub fn doubt(tx: &CaptureTx<'_>, id: &str) -> Result<bool> {
    let changed = tx
        .db()
        .execute(
            "UPDATE captures SET source_work=?1 WHERE observation_id=?2 AND state IN (?3,?4)",
            params![
                encode(&SourceWorkState::Unconfirmed)?,
                id,
                encode(&OutboxCaptureState::Incomplete)?,
                encode(&OutboxCaptureState::Interrupted)?
            ],
        )
        .map_err(failed_here!())?;
    Ok(changed != 0)
}
/// What came back for this capture was not its own, so even a finished one doesn't show that its read has ended.
pub fn distrust(tx: &CaptureTx<'_>, id: &str) -> Result<()> {
    let changed = tx
        .db()
        .execute(
            "UPDATE captures SET source_work=?1 WHERE observation_id=?2 AND state=?3",
            params![encode(&SourceWorkState::Unconfirmed)?, id, encode(&OutboxCaptureState::Quarantined)?],
        )
        .map_err(failed_here!())?;
    changed_one(changed)
}
/// An investigation writes its result down in the process that ran it, or never.
pub fn release_results(tx: &CaptureTx<'_>) -> Result<()> {
    pins::unpin_owners(tx, RESULT_OWNER)
}

/// Few reads fail, so SQLite looks for those and sorts them. Without each `+` it walks through every capture.
pub(in crate::outbox) const NEXT_ARCHIVED_QUERY: &str = "SELECT observation_id FROM captures AS c
     WHERE state IN (?1,?2) AND +source_work IN (?3,?4)
       AND connection_pending_json IS NULL AND connection_output IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM captures AS o WHERE o.observation_id=c.connection_output)
     ORDER BY +epoch,+sequence";

/// The oldest failed read whose record is archived, whose work is settled and that nothing refers to. The output
/// leaves this journal only once its archive is verified, and that archive holds what the read left behind.
pub fn next_archived(conn: &JournalRead<'_>) -> Result<Option<String>> {
    let mut query = conn.db().prepare_cached(NEXT_ARCHIVED_QUERY).map_err(failed_here!())?;
    let mut rows = query
        .query(params![
            encode(&OutboxCaptureState::Incomplete)?,
            encode(&OutboxCaptureState::Interrupted)?,
            encode(&SourceWorkState::NotStarted)?,
            encode(&SourceWorkState::Quiescent)?
        ])
        .map_err(failed_here!())?;
    while let Some(row) = rows.next().map_err(failed_here!())? {
        let id: String = row.get(0).map_err(failed_here!())?;
        if !pins::is_pinned(conn, &id)? {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

/// Whether the record of this read has left the journal with everything the read left behind.
pub fn is_archived(conn: &JournalRead<'_>, id: &str) -> Result<bool> {
    conn.db()
        .query_row(
            "SELECT connection_pending_json IS NULL AND connection_output IS NOT NULL
               AND NOT EXISTS (SELECT 1 FROM captures AS o WHERE o.observation_id=c.connection_output)
             FROM captures AS c WHERE observation_id=?1",
            [id],
            |row| row.get(0),
        )
        .map_err(failed_here!())
}

/// An operator may drop a read whose record was never started or is already archived. In between, the archive
/// still needs its files.
pub fn is_discardable(conn: &JournalRead<'_>, id: &str) -> Result<bool> {
    conn.db()
        .query_row(
            "SELECT NOT EXISTS (SELECT 1 FROM captures AS o WHERE o.observation_id=c.connection_output)
             FROM captures AS c WHERE observation_id=?1",
            [id],
            |row| row.get(0),
        )
        .map_err(failed_here!())
}
pub fn discard(tx: &CaptureTx<'_>, id: &str) -> Result<()> {
    pins::unpin_pair(tx, &pin_owner(id), id)
}

pub(super) const CHARGES: &[Charge] = &[Charge {
    name: "connection_control",
    table: "captures",
    bytes: "coalesce(octet_length($.connection_pending_json),0)",
}];

#[cfg(any(test, feature = "test-support"))]
pub fn charged_bytes(conn: &JournalRead<'_>) -> Result<u64> {
    crate::outbox::repository::charges::bytes_of(conn, CHARGES)
}
