//! Capture retention and history witnesses are journal state. Write them in the transaction
//! that changes the protected inputs, so a failed compaction cannot invalidate a valid witness.
use super::{CaptureTx, JournalRead, OutboxProblem, SourceWorkState, encode, problem};
use crate::outbox::OriginalHistoryWitness;
use culprit_model::{Result, locate_error};
use rusqlite::params;
use std::collections::BTreeSet;

pub fn original_history(conn: &JournalRead<'_>) -> Result<OriginalHistoryWitness> {
    let witness = conn
        .db()
        .query_row("SELECT original_history_complete,original_history_generation FROM metadata", [], |row| {
            Ok(OriginalHistoryWitness { complete: row.get(0)?, generation: row.get(1)? })
        })
        .map_err(failed_here!())?;
    if witness.generation < 0 {
        return Err(locate_error!(problem(OutboxProblem::Integrity)));
    }
    Ok(witness)
}

pub fn advance_original_history(tx: &CaptureTx<'_>) -> Result<()> {
    write_original_history(tx, original_history(tx)?.complete, 1)
}

/// Removing a local group invalidates the completeness proof for the local index. It adds no group, so whoever is
/// reading the history of another group can go on.
pub(crate) fn retire_original_history(tx: &CaptureTx<'_>) -> Result<()> {
    write_original_history(tx, false, 0)
}

fn write_original_history(tx: &CaptureTx<'_>, complete: bool, added: i64) -> Result<()> {
    let changed = tx.db().execute(
        "UPDATE metadata SET original_history_generation=original_history_generation+?3,original_history_complete=?1
         WHERE typeof(original_history_generation)='integer' AND original_history_generation>=0 AND original_history_generation<?2",
        params![complete, i64::MAX, added],
    ).map_err(failed_here!())?;
    require_single_generation(changed)
}

pub fn diagnostic_generation(conn: &JournalRead<'_>) -> Result<i64> {
    let value = conn
        .db()
        .query_row("SELECT diagnostic_gc_generation FROM metadata", [], |row| row.get::<_, i64>(0))
        .map_err(failed_here!())?;
    if value < 0 {
        return Err(locate_error!(problem(OutboxProblem::Integrity)));
    }
    Ok(value)
}

pub(crate) fn advance_diagnostic_generation(tx: &CaptureTx<'_>) -> Result<()> {
    let changed = tx.db().execute(
        "UPDATE metadata SET diagnostic_gc_generation=diagnostic_gc_generation+1
         WHERE typeof(diagnostic_gc_generation)='integer' AND diagnostic_gc_generation>=0 AND diagnostic_gc_generation<?1",
        [i64::MAX],
    ).map_err(failed_here!())?;
    require_single_generation(changed)
}

fn require_single_generation(changed: usize) -> Result<()> {
    if changed != 1 {
        return Err(locate_error!(problem(OutboxProblem::Integrity)));
    }
    Ok(())
}

/// Whether the queue could let go of one of these. `steps` and `inputs` select observation IDs. The conditions are those of
/// `pinned_ids`, `unsettled_capture_ids` and, for inputs, `originals_requiring_inputs`, but nothing is read beyond the first
/// that is free.
pub(crate) fn any_free(conn: &JournalRead<'_>, steps: &str, inputs: &str) -> Result<bool> {
    let held = "observation_id IN (SELECT observation_id FROM diagnostic_pins)
        OR observation_id IN (SELECT observation_id FROM captures WHERE source_work IN (?1,?2))";
    let required =
        "observation_id IN (SELECT observation_id FROM captures WHERE source_work<>?3 OR archive_range IS NULL)";
    let any = format!(
        "SELECT EXISTS(SELECT 1 FROM ({steps}) WHERE NOT ({held}))
         OR EXISTS(SELECT 1 FROM ({inputs}) WHERE NOT ({held}) AND NOT ({required}))"
    );
    let mut any = conn.db().prepare_cached(&any).map_err(failed_here!())?;
    let states = [SourceWorkState::Active, SourceWorkState::Unconfirmed, SourceWorkState::Quiescent];
    let [active, unconfirmed, quiescent] = states.map(|state| encode(&state));
    any.query_row([active?, unconfirmed?, quiescent?], |row| row.get(0)).map_err(failed_here!())
}

/// Only an absent original or a quiescent one with a verified archive acknowledgement
/// may release a replay input. An in-progress source can still publish new evidence.
pub(crate) fn originals_requiring_inputs(tx: &CaptureTx<'_>) -> Result<BTreeSet<String>> {
    let mut query = tx
        .db()
        .prepare("SELECT observation_id FROM captures WHERE source_work<>?1 OR archive_range IS NULL")
        .map_err(failed_here!())?;
    query
        .query_map([encode(&SourceWorkState::Quiescent)?], |row| row.get(0))
        .map_err(failed_here!())?
        .collect::<rusqlite::Result<_>>()
        .map_err(failed_here!())
}
