//! Capture-table access for the connection-attempt record.
use super::*;

impl Journal {
    pub(in crate::outbox) fn pending_connection_control(conn: &Connection, id: &str) -> Result<Option<String>> {
        conn.query_row("SELECT connection_pending_json FROM captures WHERE observation_id=?1", [id], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    pub(in crate::outbox) fn save_pending_connection_control(conn: &Connection, id: &str, encoded: &str) -> Result<()> {
        if conn.execute("UPDATE captures SET connection_pending_json=?1 WHERE observation_id=?2 AND connection_result_json IS NULL AND connection_pending_json IS NOT NULL", params![encoded, id]).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))? != 1 {
        return Err(locate_error!(culprit_model::error_detail::DeliveryProblem::Conflict.error()));
    }
        Ok(())
    }

    pub(in crate::outbox) fn mark_empty_connection_original(tx: &Transaction<'_>, id: &str) -> Result<()> {
        tx.execute("UPDATE captures SET connection_empty_original=1 WHERE observation_id=?1", [id])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(())
    }

    pub(in crate::outbox) fn pending_connection_controls(conn: &Connection) -> Result<u32> {
        conn.query_row("SELECT count(*) FROM captures WHERE connection_pending_json IS NOT NULL", [], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    pub(in crate::outbox) fn connection_control_bytes(conn: &Connection) -> Result<u64> {
        let bytes: i64 = conn.query_row("SELECT coalesce(sum(length(CAST(coalesce(connection_pending_json,'') AS BLOB))+length(CAST(coalesce(connection_result_json,'') AS BLOB))),0) FROM captures", [], |row| row.get(0)).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        bytes_from_sql(bytes)
    }

    pub(in crate::outbox) fn next_connection_control(conn: &Connection) -> Result<Option<String>> {
        conn.query_row(
            "SELECT observation_id FROM captures WHERE connection_pending_json IS NOT NULL AND state<>?1 ORDER BY epoch,sequence LIMIT 1",
            [encode(&OutboxCaptureState::Capturing)?], |row| row.get(0),
        ).optional().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    pub(in crate::outbox) fn retry_connection_control(
        tx: &Transaction<'_>,
        id: &str,
        state: OutboxCaptureState,
        charge: u64,
    ) -> Result<()> {
        if tx.execute("UPDATE captures SET state=?1,charged_bytes=?2,problem=NULL,manifest_sha=NULL WHERE observation_id=?3 AND state=?4 AND source_work=?5", params![encode(&OutboxCaptureState::Capturing)?,bytes_to_sql(charge)?,id,encode(&state)?,encode(&SourceWorkState::Quiescent)?]).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))? != 1 {
        return Err(locate_error!(culprit_model::error_detail::DeliveryProblem::Conflict.error()));
    }
        Ok(())
    }

    pub(in crate::outbox) fn complete_connection_control(tx: &Transaction<'_>, id: &str, encoded: &str) -> Result<()> {
        if tx.execute("UPDATE captures SET connection_result_json=?1,connection_pending_json=NULL WHERE observation_id=?2 AND connection_pending_json IS NOT NULL AND connection_result_json IS NULL",params![encoded,id]).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))? != 1 {
        return Err(locate_error!(culprit_model::error_detail::DeliveryProblem::Conflict.error()));
    }
        Ok(())
    }

    pub(in crate::outbox) fn connection_control_state(
        conn: &Connection,
        id: &str,
    ) -> Result<Option<(Option<String>, String, String)>> {
        conn.query_row(
            "SELECT connection_result_json,state,source_work FROM captures WHERE observation_id=?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    pub(in crate::outbox) fn save_connection_control_receipt(
        tx: &Transaction<'_>,
        id: &str,
        encoded: &str,
    ) -> Result<()> {
        tx.execute("UPDATE captures SET connection_result_json=?1 WHERE observation_id=?2", params![encoded, id])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(())
    }

    pub(in crate::outbox) fn is_frozen_empty_original(conn: &Connection, id: &str) -> Result<bool> {
        conn.query_row("SELECT connection_empty_original FROM captures WHERE observation_id=?1", [id], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    pub(in crate::outbox) fn retire_empty_connection_original(
        tx: &Transaction<'_>,
        id: &str,
        state: OutboxCaptureState,
    ) -> Result<()> {
        tx.execute(
            "UPDATE captures SET state=?1 WHERE observation_id=?2 AND state=?3",
            params![encode(&OutboxCaptureState::Evicting)?, id, encode(&state)?],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(())
    }

    pub(in crate::outbox) fn empty_connection_original_receipt(
        conn: &Connection,
        id: &str,
    ) -> Result<(bool, Option<String>)> {
        conn.query_row(
            "SELECT connection_empty_original,connection_result_json FROM captures WHERE observation_id=?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }
}
