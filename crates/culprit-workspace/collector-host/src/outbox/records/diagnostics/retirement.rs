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

/// What an archived diagnosis leaves. The last one of each database keeps its step, but a copy of it from the archive is
/// no more than earlier history.
const STEPS: &str = "SELECT observation_id FROM diagnostic_steps WHERE archived=1 AND result_json IS NOT NULL
     AND observation_id NOT IN (SELECT observation_id FROM diagnostic_heads)";
pub(in crate::outbox) const INPUTS: &str = "SELECT observation_id FROM diagnostic_inputs AS i WHERE acknowledged=1
     AND NOT EXISTS(SELECT 1 FROM diagnostic_steps AS s WHERE s.input_id=i.observation_id)";

/// The current checkpoint and every queued/native/focus owner remain authoritative, including Deferred work.
pub fn compact<E: CheckpointEpisode + DeserializeOwned>(tx: &CaptureTx<'_>) -> Result<()> {
    let steps = capture_journal::retention::free(tx, STEPS)?;
    if steps.is_empty() && capture_journal::retention::free_inputs(tx, INPUTS)?.is_empty() {
        return Ok(());
    }
    // These are megabytes to read, check and decode, so not after each archived capture.
    let known = known_to_checkpoints::<E>(tx)?;
    let mut changed = 0;
    for id in steps.iter().filter(|id| !known.contains(*id)) {
        changed +=
            tx.db().execute("DELETE FROM diagnostic_steps WHERE observation_id=?1", [id]).map_err(failed_here!())?;
    }
    // A step that has just gone can have been the last to need its input.
    for id in capture_journal::retention::free_inputs(tx, INPUTS)?.iter().filter(|id| !known.contains(*id)) {
        // Restored bytes and their exact quota charge retire in this same atomic row deletion.
        changed +=
            tx.db().execute("DELETE FROM diagnostic_inputs WHERE observation_id=?1", [id]).map_err(failed_here!())?;
    }
    if changed > 0 {
        capture_journal::retention::advance_diagnostic_generation(tx)?;
    }
    Ok(())
}

/// What the saved state of a database refers to.
fn known_to_checkpoints<E: CheckpointEpisode + DeserializeOwned>(conn: &JournalRead<'_>) -> Result<BTreeSet<String>> {
    let mut known = BTreeSet::new();
    checkpoint::visit_heads(conn, "", [], |head| {
        let checkpoint = head.checkpoint::<E>()?;
        known.insert(checkpoint.input.capture.observation_id.clone());
        checkpoint.visit_episode_captures(|observation| {
            known.insert(observation.to_owned());
            Ok(())
        })
    })?;
    Ok(known)
}
