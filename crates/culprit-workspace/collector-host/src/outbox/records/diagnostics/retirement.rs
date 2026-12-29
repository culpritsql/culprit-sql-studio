//! Keep archived replay metadata while any current checkpoint or original still requires it.
use super::*;
use culprit_protocol::CheckpointEpisode;
use serde::de::DeserializeOwned;
use std::collections::BTreeSet;

/// Holds the last diagnosis of a database, and the originals of its open incidents.
pub fn head_owner(scope: &str) -> String {
    format!("head:{scope}")
}

/// The archive has this diagnosis. The originals of its open incidents stay for the analysis of their last revision.
pub fn release_archived_head(tx: &CaptureTx<'_>, id: &str) -> Result<()> {
    checkpoint::visit_heads(tx, "WHERE observation_id=?1", [id], |head| {
        capture_journal::pins::unpin_pair(tx, &head_owner(head.scope), id)
    })
}

/// The originals of open incidents go as well, if the archive has the last diagnosis, and so do the reads that later
/// incidents could be compared with.
pub fn release_open_incidents(tx: &CaptureTx<'_>) -> Result<()> {
    super::cases::release_later_reads(tx)?;
    checkpoint::visit_heads(tx, "", [], |head| {
        let archived = !crate::outbox::repository::awaits_archive(tx, &head.receipt.capture.observation_id)?;
        if archived { capture_journal::unpin_owner(tx, &head_owner(head.scope)) } else { Ok(()) }
    })
}

/// This is called only in the transaction that records an exact verified archive/eviction receipt.
pub fn archived(tx: &CaptureTx<'_>, observation_id: &str) -> Result<()> {
    tx.db().execute(
        "UPDATE diagnostic_steps SET archived=1,update_json=NULL WHERE observation_id=?1 AND result_json IS NOT NULL",
        [observation_id],
    )
    .map_err(failed_here!())?;
    let groups = {
        let mut remove = tx
            .db()
            .prepare("DELETE FROM diagnostic_original_groups WHERE observation_id=?1 RETURNING group_key")
            .map_err(failed_here!())?;
        remove
            .query_map([observation_id], |row| row.get::<_, String>(0))
            .map_err(failed_here!())?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(failed_here!())?
    };
    if !groups.is_empty() {
        for key in groups {
            capture_journal::unpin_owner(tx, &format!("original-group:{key}"))?;
        }
        capture_journal::retention::retire_original_history(tx)?;
    }
    Ok(())
}

/// The current checkpoint and every queued/native/focus owner remain authoritative, including Deferred work.
pub fn compact<E: CheckpointEpisode + DeserializeOwned>(tx: &CaptureTx<'_>) -> Result<()> {
    if !may_compact(tx)? {
        return Ok(());
    }
    let (mut protected, latest) = protected_captures::<E>(tx)?;
    let steps = {
        let mut query = tx
            .db()
            .prepare("SELECT observation_id FROM diagnostic_steps WHERE archived=1 AND result_json IS NOT NULL")
            .map_err(failed_here!())?;
        query
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(failed_here!())?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(failed_here!())?
    };
    let mut changed = 0;
    for id in steps {
        if !protected.contains(&id) && !latest.contains(&id) {
            changed += tx
                .db()
                .execute("DELETE FROM diagnostic_steps WHERE observation_id=?1", [&id])
                .map_err(failed_here!())?;
        }
    }
    protected.extend(capture_journal::retention::originals_requiring_inputs(tx)?);
    let inputs = {
        let mut query = tx
            .db()
            .prepare(
                "SELECT i.observation_id FROM diagnostic_inputs i
                 WHERE i.acknowledged=1
                   AND NOT EXISTS(SELECT 1 FROM diagnostic_steps s WHERE s.input_id=i.observation_id)",
            )
            .map_err(failed_here!())?;
        query
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(failed_here!())?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(failed_here!())?
    };
    for id in inputs {
        if !protected.contains(&id) {
            // Restored bytes and their exact quota charge retire in this same atomic row deletion.
            changed += tx
                .db()
                .execute("DELETE FROM diagnostic_inputs WHERE observation_id=?1", [&id])
                .map_err(failed_here!())?;
        }
    }
    if changed > 0 {
        capture_journal::retention::advance_diagnostic_generation(tx)?;
    }
    Ok(())
}

/// Whether a row is left that neither the queue nor the last diagnosis of a database holds. The saved states can hold more,
/// but they are megabytes that would have to be read, checked and decoded after each archived capture.
fn may_compact(conn: &JournalRead<'_>) -> Result<bool> {
    let steps = "SELECT observation_id FROM diagnostic_steps WHERE archived=1 AND result_json IS NOT NULL
         AND observation_id NOT IN (SELECT observation_id FROM diagnostic_heads)";
    let inputs = "SELECT observation_id FROM diagnostic_inputs AS i WHERE acknowledged=1
         AND NOT EXISTS(SELECT 1 FROM diagnostic_steps AS s WHERE s.input_id=i.observation_id)";
    capture_journal::retention::any_free(conn, steps, inputs)
}

/// Beside what the current state needs, the last diagnosis of each database. It keeps its step, but a copy of it from the
/// archive is no more than earlier history.
fn protected_captures<E: CheckpointEpisode + DeserializeOwned>(
    conn: &JournalRead<'_>,
) -> Result<(BTreeSet<String>, BTreeSet<String>)> {
    let mut latest = BTreeSet::new();
    let mut protected = capture_journal::pins::pinned_ids(conn)?;
    protected.extend(crate::outbox::repository::unsettled_capture_ids(conn)?);
    checkpoint::visit_heads(conn, "", [], |head| {
        let checkpoint = head.checkpoint::<E>()?;
        latest.insert(head.receipt.capture.observation_id);
        protected.insert(checkpoint.input.capture.observation_id.clone());
        checkpoint.visit_episode_captures(|observation| {
            protected.insert(observation.to_owned());
            Ok(())
        })
    })?;
    Ok((protected, latest))
}
