//! What a capture still owes about its connection attempt, and the receipt of the output that told it.
//! This store owns the `connection_*` columns. The capture's state and charge stay with the repository.
use super::*;
use crate::outbox::repository::{bytes_from_sql, encode, pins};
use culprit_protocol::OutboxCaptureState;

fn pin_owner(id: &str) -> String {
    format!("connection-control:{id}")
}

/// The original stays until its output is complete.
pub fn enroll(tx: &CaptureTx<'_>, id: &str, encoded: &str) -> Result<()> {
    tx.db()
        .execute("UPDATE captures SET connection_pending_json=?1 WHERE observation_id=?2", params![encoded, id])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    pins::pin_new(tx, &pin_owner(id), id)
}

pub fn pending(conn: &JournalRead<'_>, id: &str) -> Result<Option<String>> {
    conn.db()
        .query_row("SELECT connection_pending_json FROM captures WHERE observation_id=?1", [id], |row| row.get(0))
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}

pub fn save_pending(tx: &CaptureTx<'_>, id: &str, encoded: &str) -> Result<()> {
    let updated = tx
        .db()
        .execute(
            "UPDATE captures SET connection_pending_json=?1 WHERE observation_id=?2 AND connection_result_json IS NULL AND connection_pending_json IS NOT NULL",
            params![encoded, id],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if updated != 1 {
        return Err(locate_error!(DeliveryProblem::Conflict.error()));
    }
    Ok(())
}

pub fn pending_count(conn: &JournalRead<'_>) -> Result<u32> {
    conn.db()
        .query_row("SELECT count(*) FROM captures WHERE connection_pending_json IS NOT NULL", [], |row| row.get(0))
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}

pub fn next(conn: &JournalRead<'_>) -> Result<Option<String>> {
    conn.db()
        .query_row(
            "SELECT observation_id FROM captures WHERE connection_pending_json IS NOT NULL AND state<>?1 ORDER BY epoch,sequence LIMIT 1",
            [encode(&OutboxCaptureState::Capturing)?],
            |row| row.get(0),
        )
        .optional()
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}

pub fn is_enrolled(conn: &JournalRead<'_>, id: &str) -> Result<bool> {
    conn.db()
        .query_row(
            "SELECT connection_pending_json IS NOT NULL OR connection_result_json IS NOT NULL FROM captures WHERE observation_id=?1",
            [id],
            |row| row.get(0),
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}

pub fn complete(tx: &CaptureTx<'_>, id: &str, encoded: &str) -> Result<()> {
    let updated = tx
        .db()
        .execute(
            "UPDATE captures SET connection_result_json=?1,connection_pending_json=NULL WHERE observation_id=?2 AND connection_pending_json IS NOT NULL AND connection_result_json IS NULL",
            params![encoded, id],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if updated != 1 {
        return Err(locate_error!(DeliveryProblem::Conflict.error()));
    }
    pins::unpin_pair(tx, &pin_owner(id), id)
}

/// The receipt, if the capture is still here.
pub fn receipt(conn: &JournalRead<'_>, id: &str) -> Result<Option<String>> {
    conn.db()
        .query_row("SELECT connection_result_json FROM captures WHERE observation_id=?1", [id], |row| row.get(0))
        .optional()
        .map(Option::flatten)
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}

pub fn save_receipt(tx: &CaptureTx<'_>, id: &str, encoded: &str) -> Result<()> {
    tx.db()
        .execute("UPDATE captures SET connection_result_json=?1 WHERE observation_id=?2", params![encoded, id])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    Ok(())
}

pub fn mark_empty(tx: &CaptureTx<'_>, id: &str) -> Result<()> {
    tx.db()
        .execute("UPDATE captures SET connection_empty_original=1 WHERE observation_id=?1", [id])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    Ok(())
}

/// Whether the original held no native evidence when it was frozen.
pub fn is_empty(conn: &JournalRead<'_>, id: &str) -> Result<bool> {
    conn.db()
        .query_row("SELECT connection_empty_original FROM captures WHERE observation_id=?1", [id], |row| row.get(0))
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}

pub fn charged_bytes(conn: &JournalRead<'_>) -> Result<u64> {
    let bytes = conn
        .db()
        .query_row(
            "SELECT coalesce(sum(length(CAST(coalesce(connection_pending_json,'') AS BLOB))+length(CAST(coalesce(connection_result_json,'') AS BLOB))),0) FROM captures",
            [],
            |row| row.get(0),
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    bytes_from_sql(bytes)
}
