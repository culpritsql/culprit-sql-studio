//! How far each file feed has read. A head moves only with the capture that holds the bytes before it.
use super::*;
use crate::outbox::repository::{bytes_from_sql, decode, encode, settle_file_capture, used_bytes};
use culprit_protocol::{CollectionStop, FileFeedPosition, FileFeedRange};

pub(crate) const SCHEMA: &str = "CREATE TABLE file_feed_heads(
  feed_id TEXT PRIMARY KEY CHECK(length(feed_id)=64),
  position TEXT CHECK(length(CAST(position AS BLOB))<=1024),
  pending_capture TEXT UNIQUE REFERENCES captures(observation_id),
  CHECK(position IS NOT NULL OR pending_capture IS NOT NULL)
);";

pub fn position(conn: &JournalRead<'_>, feed_id: &str) -> Result<Option<FileFeedPosition>> {
    let encoded: Option<Option<String>> = conn
        .db()
        .query_row("SELECT position FROM file_feed_heads WHERE feed_id=?1", [feed_id], |row| row.get(0))
        .optional()
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let position: Option<FileFeedPosition> = encoded.flatten().map(|value| decode(&value)).transpose()?;
    if position.as_ref().is_some_and(|position| !position.is_valid()) {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    Ok(position)
}

pub fn restore(tx: &CaptureTx<'_>, id: &str, archived: &FileFeedPosition, max_bytes: u64) -> Result<()> {
    if let Some(local) = position(tx, id)? {
        if local.segment > archived.segment
            || local.segment == archived.segment
                && local.file_id == archived.file_id
                && (local.offset > archived.offset && !archived.sealed
                    || local.offset == archived.offset
                        && local.anchor == archived.anchor
                        && (!archived.sealed || local.sealed))
        {
            return Ok(());
        }
        // A divergent, nonempty volume needs reconciliation. Its pending originals still own their offsets.
        return Err(locate_error!(DeliveryProblem::Conflict.error()));
    }
    tx.db()
        .execute("INSERT INTO file_feed_heads(feed_id,position) VALUES(?1,?2)", params![id, encode(archived)?])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if used_bytes(tx)? > max_bytes {
        return Err(locate_error!(DeliveryProblem::Capacity.error()));
    }
    Ok(())
}

pub fn reserve(
    tx: &CaptureTx<'_>,
    feed_id: &str,
    expected_previous: Option<&FileFeedPosition>,
    observation_id: &str,
) -> Result<()> {
    if position(tx, feed_id)?.as_ref() != expected_previous {
        return Err(locate_error!(CollectionStop::SourceChanged.error()));
    }
    let registered = tx
        .db()
        .execute(
            "INSERT INTO file_feed_heads(feed_id,pending_capture) VALUES(?1,?2)
             ON CONFLICT(feed_id) DO UPDATE SET pending_capture=excluded.pending_capture WHERE pending_capture IS NULL",
            params![feed_id, observation_id],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if registered != 1 || !settle_file_capture(tx, observation_id)? {
        return Err(locate_error!(DeliveryProblem::Conflict.error()));
    }
    Ok(())
}

pub fn accept(tx: &CaptureTx<'_>, capture_id: &str, range: Option<&FileFeedRange>) -> Result<()> {
    let reserved_feed: Option<String> = tx
        .db()
        .query_row("SELECT feed_id FROM file_feed_heads WHERE pending_capture=?1", [capture_id], |row| row.get(0))
        .optional()
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let range = match (reserved_feed, range) {
        (None, None) => return Ok(()),
        (Some(id), Some(range)) if id == range.feed_id => range,
        _ => return Err(locate_error!(DeliveryProblem::Integrity.error())),
    };
    if range.bytes_read().is_none() || position(tx, &range.feed_id)? != range.previous {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    let updated = tx
        .db()
        .execute(
            "UPDATE file_feed_heads SET position=?1,pending_capture=NULL WHERE feed_id=?2 AND pending_capture=?3",
            params![encode(&range.end)?, range.feed_id, capture_id],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if updated != 1 {
        return Err(locate_error!(DeliveryProblem::Conflict.error()));
    }
    Ok(())
}

pub fn abandon(tx: &CaptureTx<'_>, capture_id: &str) -> Result<()> {
    tx.db()
        .execute("DELETE FROM file_feed_heads WHERE position IS NULL AND pending_capture=?1", [capture_id])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    tx.db()
        .execute("UPDATE file_feed_heads SET pending_capture=NULL WHERE pending_capture=?1", [capture_id])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    Ok(())
}

pub fn charged_bytes(conn: &JournalRead<'_>) -> Result<u64> {
    let bytes = conn
        .db()
        .query_row(
            "SELECT coalesce(sum(length(feed_id)+length(coalesce(position,''))+length(coalesce(pending_capture,''))+128),0) FROM file_feed_heads",
            [],
            |row| row.get(0),
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    bytes_from_sql(bytes)
}
