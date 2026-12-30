//! Capture retention and history witnesses are journal state. Write them in the transaction
//! that changes the protected inputs, so a failed compaction cannot invalidate a valid witness.
use super::{CaptureTx, JournalRead, OutboxProblem, SourceWorkState, encode, problem};
use crate::outbox::OriginalHistoryWitness;
use culprit_model::{Result, locate_error};
use rusqlite::{params, params_from_iter};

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

/// Which of these observations neither a pin nor a read that may still go on holds. `chosen` selects them.
pub(crate) fn free(conn: &JournalRead<'_>, chosen: &str) -> Result<Vec<String>> {
    free_unless(conn, chosen, "source_work IN (?1,?2)", &[SourceWorkState::Active, SourceWorkState::Unconfirmed])
}

/// The same for replay inputs. Only an absent original or a quiescent one with a verified archive acknowledgement
/// may release one. An in-progress source can still publish new evidence.
pub(crate) fn free_inputs(conn: &JournalRead<'_>, chosen: &str) -> Result<Vec<String>> {
    free_unless(conn, chosen, REQUIRED, &[SourceWorkState::Quiescent])
}
pub(super) const REQUIRED: &str = "source_work<>?1 OR archive_range IS NULL";

/// Each row looks for its own capture. A list of all captures would be made anew after every archived one.
pub(super) fn free_query(chosen: &str, held: &str) -> String {
    format!(
        "SELECT observation_id FROM ({chosen}) AS kept
         WHERE NOT EXISTS(SELECT 1 FROM diagnostic_pins AS p WHERE p.observation_id=kept.observation_id)
           AND NOT EXISTS(SELECT 1 FROM captures AS c WHERE c.observation_id=kept.observation_id AND ({held}))"
    )
}

fn free_unless(conn: &JournalRead<'_>, chosen: &str, held: &str, states: &[SourceWorkState]) -> Result<Vec<String>> {
    let mut free = conn.db().prepare_cached(&free_query(chosen, held)).map_err(failed_here!())?;
    let states = states.iter().map(encode).collect::<Result<Vec<_>>>()?;
    free.query_map(params_from_iter(states), |row| row.get(0))
        .map_err(failed_here!())?
        .collect::<rusqlite::Result<_>>()
        .map_err(failed_here!())
}
