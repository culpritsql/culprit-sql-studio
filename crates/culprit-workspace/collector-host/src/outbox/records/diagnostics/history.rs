//! Only exact original associations can transfer their retention pins.
use super::*;

const ORIGINAL_INDEX_CHARGE: u32 = 128;
const HISTORY_OWNER: &str = "original-history:";
/// What the diagnosis of this input holds of earlier incidents.
pub fn history_owner(input: &str) -> String {
    format!("{HISTORY_OWNER}{input}")
}

pub fn original_group(conn: &JournalRead<'_>, key: &str) -> Result<Option<(String, u32)>> {
    conn.db()
        .query_row(
            "SELECT observation_id,row_ordinal FROM diagnostic_original_groups WHERE group_key=?1",
            [key],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(failed_here!())
}
pub fn original_history(conn: &JournalRead<'_>, observation: &str) -> Result<Option<String>> {
    conn.db()
        .query_row(
            "SELECT original_history_json FROM diagnostic_inputs WHERE observation_id=?1",
            [observation],
            |row| row.get(0),
        )
        .map_err(failed_here!())
}
pub fn attach_history(tx: &CaptureTx<'_>, observation: &str, json: &str) -> Result<()> {
    let charged_bytes = u32::try_from(json.len()).map_err(|_| locate_error!(problem(OutboxProblem::Capacity)))?;

    let attached = tx
        .db()
        .execute(
            "UPDATE diagnostic_inputs SET original_history_json=?1,charged_bytes=charged_bytes+?2
             WHERE observation_id=?3 AND original_history_json IS NULL",
            params![json, charged_bytes, observation],
        )
        .map_err(failed_here!())?;
    if attached != 1 {
        return Err(locate_error!(DeliveryProblem::Conflict.error()));
    }
    Ok(())
}
/// Gives back what waiting diagnoses hold of earlier incidents. Each collects all of it again at its next try.
pub fn release_histories(tx: &CaptureTx<'_>) -> Result<()> {
    for owner in capture_journal::pins::owners(tx, HISTORY_OWNER, u32::MAX)? {
        tx.db()
            .execute(
                "UPDATE diagnostic_inputs
                 SET charged_bytes=charged_bytes-octet_length(original_history_json),original_history_json=NULL
                 WHERE observation_id=?1 AND original_history_json IS NOT NULL",
                [owner.strip_prefix(HISTORY_OWNER)],
            )
            .map_err(failed_here!())?;
        capture_journal::unpin_owner(tx, &owner)?;
    }
    Ok(())
}
pub fn replace_original_group(tx: &CaptureTx<'_>, capture: &CaptureIdentity, key: &str, ordinal: usize) -> Result<()> {
    let ordinal = u32::try_from(ordinal).map_err(|_| locate_error!(integrity()))?;
    let pin_owner = format!("original-group:{key}");
    capture_journal::unpin_owner(tx, &pin_owner)?;
    tx.db().execute("INSERT INTO diagnostic_original_groups VALUES(?1,?2,?3,?4) ON CONFLICT(group_key) DO UPDATE SET observation_id=excluded.observation_id,row_ordinal=excluded.row_ordinal",
            params![key,capture.observation_id,ordinal,ORIGINAL_INDEX_CHARGE]).map_err(failed_here!())?;
    capture_journal::pin(tx, &pin_owner, &capture.observation_id)?;
    Ok(())
}
pub fn consumed_parents(conn: &JournalRead<'_>, version: u32, encoded: &str) -> Result<Vec<String>> {
    let mut query = conn
        .db()
        .prepare(
            "SELECT parent_json FROM diagnostic_inputs WHERE controller_version=?1 AND acknowledged=1
             AND evidence_only=0 AND lineage_json=?2 LIMIT 2",
        )
        .map_err(failed_here!())?;
    query
        .query_map(params![version, encoded], |row| row.get::<_, String>(0))
        .map_err(failed_here!())?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(failed_here!())
}
