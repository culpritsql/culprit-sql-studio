//! Archive acknowledgement retires local replay metadata; the recovery pending index owns old work admission.
use super::*;
use crate::failure::journal_failure;
use culprit_model::locate_error;
use rusqlite::Connection;

pub(crate) fn generation(conn: &Connection) -> Result<i64> {
    let value = conn
        .query_row("SELECT diagnostic_gc_generation FROM metadata", [], |row| row.get::<_, i64>(0))
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if value < 0 {
        return Err(locate_error!(integrity()));
    }
    Ok(value)
}

pub(crate) fn archived_capture(tx: &Transaction<'_>, capture: &capture_journal::Capture) -> Result<()> {
    if capture.request.collection() == TelemetryCollection::Diagnostics {
        tx.execute(
            "DELETE FROM diagnostic_pins WHERE owner IN (SELECT 'head:' || controller_key FROM diagnostic_heads WHERE observation_id=?1)",
            [&capture.identity.observation_id],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    }
    archived(tx, &capture.identity.observation_id)
}

/// This is called only in the transaction that records an exact verified archive/eviction receipt.
pub(crate) fn archived(tx: &Transaction<'_>, observation_id: &str) -> Result<()> {
    tx.execute(
        "UPDATE diagnostic_steps SET archived=1,update_json=NULL WHERE observation_id=?1 AND result_json IS NOT NULL",
        [observation_id],
    )
    .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    tx.execute("UPDATE metadata SET original_history_complete=0 WHERE EXISTS(SELECT 1 FROM diagnostic_original_groups WHERE observation_id=?1)", [observation_id]).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    tx.execute("DELETE FROM diagnostic_pins WHERE owner IN(SELECT 'original-group:'||group_key FROM diagnostic_original_groups WHERE observation_id=?1)", [observation_id]).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let removed = tx
        .execute("DELETE FROM diagnostic_original_groups WHERE observation_id=?1", [observation_id])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if removed > 0 {
        crate::outbox::repository::advance_original_history_generation(tx)?;
    }
    compact(tx)
}

/// The current checkpoint and every queued/native/focus owner remain authoritative, including Deferred work.
pub(crate) fn compact(tx: &Transaction<'_>) -> Result<()> {
    let protected = protected_captures(tx)?;
    let steps = {
        let mut query = tx
            .prepare("SELECT observation_id FROM diagnostic_steps WHERE archived=1 AND result_json IS NOT NULL")
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        query
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
    };
    let mut changed = 0;
    for id in steps {
        if !protected.contains(&id) {
            changed += tx
                .execute("DELETE FROM diagnostic_steps WHERE observation_id=?1", [&id])
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        }
    }
    let inputs = {
        let mut query = tx
            .prepare(
                "SELECT i.observation_id FROM diagnostic_inputs i
                 LEFT JOIN captures c ON c.observation_id=i.observation_id
                 WHERE i.acknowledged=1
                   AND NOT EXISTS(SELECT 1 FROM diagnostic_steps s WHERE s.input_id=i.observation_id)
                   AND (c.observation_id IS NULL OR (c.source_work=?1 AND c.archive_range IS NOT NULL))",
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        query
            .query_map([encode(&SourceWorkState::Quiescent)?], |row| row.get::<_, String>(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
    };
    for id in inputs {
        if !protected.contains(&id) {
            // Restored bytes and their exact quota charge retire in this same atomic row deletion.
            changed += tx
                .execute("DELETE FROM diagnostic_inputs WHERE observation_id=?1", [&id])
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        }
    }
    if changed > 0 {
        let next = generation(tx)?.checked_add(1).ok_or_else(|| locate_error!(integrity()))?;
        tx.execute("UPDATE metadata SET diagnostic_gc_generation=?1", [next])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    }
    Ok(())
}

fn protected_captures(conn: &Connection) -> Result<BTreeSet<String>> {
    let mut protected = {
        let mut query = conn
            .prepare("SELECT DISTINCT observation_id FROM diagnostic_pins")
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        query
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
            .collect::<rusqlite::Result<BTreeSet<_>>>()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
    };
    protected.extend(crate::outbox::repository::unsettled_capture_ids(conn)?);
    let mut query = conn
        .prepare("SELECT observation_id,checkpoint_json FROM diagnostic_heads")
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let mut rows =
        query.query([]).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    while let Some(row) =
        rows.next().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
    {
        protected
            .insert(row.get(0).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?);
        let json: String =
            row.get(1).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if json.len() > MAX_CHECKPOINT_BYTES {
            return Err(locate_error!(integrity()));
        }
        let checkpoint: DiagnosticCheckpoint = decode(&json)?;
        if !checkpoint.is_valid() {
            return Err(locate_error!(integrity()));
        }
        protected.insert(checkpoint.input.capture.observation_id.clone());
        for reference in super::journal::checkpoint_references(&checkpoint) {
            protected.insert(reference.capture.observation_id.clone());
        }
        for episode in &checkpoint.episodes {
            for result in episode.source_read_captures() {
                protected.insert(result.capture.observation_id.clone());
            }
            if let Some(recovery) = &episode.recovery {
                protected.insert(recovery.capture().capture.observation_id.clone());
                if let DiagnosticRecoveryProof::FocusedParticipantGone { parent, .. } = recovery {
                    protected.insert(parent.capture.observation_id.clone());
                }
            }
        }
    }
    Ok(protected)
}
