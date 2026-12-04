use super::*;

// Operator deletion has its own intent. It cannot certify remote archival.
pub(super) const SCHEMA: &str = "
CREATE TABLE capture_discard(
    slot INTEGER PRIMARY KEY CHECK(slot=1),
    observation_id TEXT NOT NULL REFERENCES captures(observation_id)
);";

impl Journal {
    pub(in crate::outbox) fn pending_discard(&self) -> Result<Option<String>> {
        self.conn
            .query_row("SELECT observation_id FROM capture_discard WHERE slot=1", [], |row| row.get(0))
            .optional()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    pub(in crate::outbox) fn check_discard(&self, id: &str) -> Result<()> {
        let capture = self.capture(id)?;
        if matches!(capture.source_work, SourceWorkState::Active | SourceWorkState::Unconfirmed) {
            return Err(locate_error!(problem(OutboxProblem::SourceUnconfirmed)));
        }
        let referenced: bool = self
            .conn
            .query_row(
                "SELECT archive_range IS NOT NULL OR archive_digest IS NOT NULL
                 OR connection_pending_json IS NOT NULL OR connection_result_json IS NOT NULL
                 OR EXISTS(SELECT 1 FROM batches WHERE observation_id=?1)
                 OR EXISTS(SELECT 1 FROM range_heads WHERE observation_id=?1)
                 OR EXISTS(SELECT 1 FROM diagnostic_pins WHERE observation_id=?1)
             FROM captures WHERE observation_id=?1",
                [id],
                |row| row.get(0),
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if !matches!(capture.state, OutboxCaptureState::Incomplete | OutboxCaptureState::Interrupted)
            || capture.request.collection().is_local_output()
            || referenced
        {
            return Err(locate_error!(
                problem(OutboxProblem::Integrity),
                "outbox.discard.unpublished_terminal_capture"
            ));
        }
        Ok(())
    }

    pub(in crate::outbox) fn record_discard(&mut self, id: &str) -> Result<()> {
        self.conn
            .execute("INSERT INTO capture_discard(slot,observation_id) VALUES(1,?1)", [id])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(())
    }

    pub(in crate::outbox) fn complete_discard(&mut self, id: &str) -> Result<()> {
        let tx = self
            .conn
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let recorded = tx
            .execute("DELETE FROM capture_discard WHERE slot=1 AND observation_id=?1", [id])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if recorded != 1 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let removed = tx
            .execute("DELETE FROM captures WHERE observation_id=?1", [id])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if removed != 1 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }
}
