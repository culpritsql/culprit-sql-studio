//! Archive acknowledgement retires local replay metadata; the recovery pending index owns old work admission.
use super::*;
use crate::failure::journal_failure;
use culprit_model::locate_error;
use rusqlite::Connection;

pub(crate) use capture_journal::retention::diagnostic_generation as generation;

pub(crate) fn archived_capture(tx: &Transaction<'_>, capture: &capture_journal::Capture) -> Result<()> {
    if capture.request.collection() == TelemetryCollection::Diagnostics {
        let mut heads = tx
            .prepare("SELECT controller_key FROM diagnostic_heads WHERE observation_id=?1")
            .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
        let keys = heads
            .query_map([&capture.identity.observation_id], |row| row.get::<_, String>(0))
            .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
        for key in keys {
            let key = key.map_err(|error| journal_failure(locate_error!(storage()), &error))?;
            capture_journal::unpin_owner(tx, &format!("head:{key}"))?;
        }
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
    let groups = {
        let mut remove = tx
            .prepare("DELETE FROM diagnostic_original_groups WHERE observation_id=?1 RETURNING group_key")
            .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
        remove
            .query_map([observation_id], |row| row.get::<_, String>(0))
            .map_err(|error| journal_failure(locate_error!(storage()), &error))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|error| journal_failure(locate_error!(storage()), &error))?
    };
    if !groups.is_empty() {
        for key in groups {
            capture_journal::unpin_owner(tx, &format!("original-group:{key}"))?;
        }
        capture_journal::retention::retire_original_history(tx)?;
    }
    compact(tx)
}

/// The current checkpoint and every queued/native/focus owner remain authoritative, including Deferred work.
pub(crate) fn compact(tx: &Transaction<'_>) -> Result<()> {
    let mut protected = protected_captures(tx)?;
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
    protected.extend(capture_journal::retention::originals_requiring_inputs(tx)?);
    let inputs = {
        let mut query = tx
            .prepare(
                "SELECT i.observation_id FROM diagnostic_inputs i
                 WHERE i.acknowledged=1
                   AND NOT EXISTS(SELECT 1 FROM diagnostic_steps s WHERE s.input_id=i.observation_id)",
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        query
            .query_map([], |row| row.get::<_, String>(0))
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
        capture_journal::retention::advance_diagnostic_generation(tx)?;
    }
    Ok(())
}

fn protected_captures(conn: &Connection) -> Result<BTreeSet<String>> {
    let mut protected = capture_journal::pins::pinned_ids(conn)?;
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
