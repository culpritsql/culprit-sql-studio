//! Capture-table mutations for durable archival and eviction.
use super::*;

impl Journal {
    pub(in crate::outbox) fn next_archive(&self) -> Result<Option<String>> {
        self.conn.query_row("SELECT observation_id FROM captures WHERE state=?1 AND archive_range IS NULL ORDER BY epoch,sequence LIMIT 1",
            [encode(&OutboxCaptureState::Ready)?],|row|row.get(0)).optional().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }
    pub(in crate::outbox) fn archive_range(&self, id: &str) -> Result<Option<String>> {
        self.conn
            .query_row("SELECT archive_range FROM captures WHERE observation_id=?1", [id], |row| {
                row.get::<_, Option<String>>(0)
            })
            .optional()
            .map(|row| row.flatten())
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    pub(in crate::outbox) fn record_archive(tx: &Transaction<'_>, id: &str, range: &str, digest: &str) -> Result<()> {
        tx.execute(
            "UPDATE captures SET archive_range=?1,archive_digest=?2 WHERE observation_id=?3 AND state=?4",
            params![range, digest, id, encode(&OutboxCaptureState::Ready)?],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(())
    }

    pub(in crate::outbox) fn begin_eviction(tx: &Transaction<'_>, id: &str, range: &str, digest: &str) -> Result<()> {
        let changed = tx
            .execute(
                "UPDATE captures SET state=?1 WHERE observation_id=?2 AND state=?3",
                params![encode(&OutboxCaptureState::Evicting)?, id, encode(&OutboxCaptureState::Ready)?],
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if changed != 1 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        tx.execute(
            "UPDATE captures SET archive_range=?1,archive_digest=?2 WHERE observation_id=?3",
            params![range, digest, id],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(())
    }

    pub(in crate::outbox) fn evicting(&self) -> Result<Vec<String>> {
        let mut query = self
            .conn
            .prepare("SELECT observation_id FROM captures WHERE state=?1 LIMIT 2")
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        query
            .query_map([encode(&OutboxCaptureState::Evicting)?], |row| row.get::<_, String>(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    pub(in crate::outbox) fn remove_evicted(tx: &Transaction<'_>, id: &str) -> Result<()> {
        tx.execute("DELETE FROM range_heads WHERE observation_id=?1", [id])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        tx.execute("DELETE FROM batches WHERE observation_id=?1", [id])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let changed = tx
            .execute(
                "DELETE FROM captures WHERE observation_id=?1 AND state=?2",
                params![id, encode(&OutboxCaptureState::Evicting)?],
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if changed != 1 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        Ok(())
    }
}
