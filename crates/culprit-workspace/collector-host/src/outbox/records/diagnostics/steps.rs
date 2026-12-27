//! A reservation and its replay key must succeed or fail together.
use super::*;
pub struct StoredDiagnosticStep {
    pub id: String,
    pub update_digest: String,
    pub result: Option<String>,
}

pub struct NewStep<'a> {
    pub input_id: &'a str,
    pub scope: &'a str,
    pub expected_head: Option<&'a str>,
    pub step_id: &'a str,
    pub encoded_update: &'a str,
    pub replay_digest: &'a str,
}

pub fn enroll_step(
    tx: &CaptureTx<'_>,
    retry: Option<String>,
    identity: &CaptureIdentity,
    step: NewStep<'_>,
) -> Result<()> {
    if let Some(id) = retry {
        let removed = tx
            .db()
            .execute("DELETE FROM diagnostic_steps WHERE observation_id=?1 AND result_json IS NULL", [id])
            .map_err(failed_here!())?;
        if removed != 1 {
            return Err(locate_error!(integrity()));
        }
    }
    tx.db().execute(
        "INSERT INTO diagnostic_steps(observation_id,input_id,controller_key,expected_head,step_id,update_json,update_digest,result_json,archived)
         VALUES(?1,?2,?3,?4,?5,?6,?7,NULL,0)",
        params![
            identity.observation_id,
            step.input_id,
            step.scope,
            step.expected_head,
            step.step_id,
            step.encoded_update,
            step.replay_digest
        ],
    )
    .map_err(failed_here!())?;
    Ok(())
}

pub fn existing_step(conn: &JournalRead<'_>, input_id: &str, step_id: &str) -> Result<Option<StoredDiagnosticStep>> {
    conn.db()
        .query_row(
            "SELECT observation_id,update_digest,result_json FROM diagnostic_steps WHERE input_id=?1 AND step_id=?2",
            params![input_id, step_id],
            |row| Ok(StoredDiagnosticStep { id: row.get(0)?, update_digest: row.get(1)?, result: row.get(2)? }),
        )
        .optional()
        .map_err(failed_here!())
}
pub fn acknowledged(conn: &JournalRead<'_>, input_id: &str, version: u32) -> Result<bool> {
    conn.db()
        .query_row(
            "SELECT acknowledged FROM diagnostic_inputs WHERE observation_id=?1 AND controller_version=?2",
            params![input_id, version],
            |row| row.get(0),
        )
        .map_err(failed_here!())
}
pub struct NewInput<'a> {
    pub observation_id: &'a str,
    pub revision: Option<&'a CaptureRevision>,
    pub version: u32,
    pub parent_json: &'a str,
    pub source_json: &'a str,
    pub connection: &'a str,
    pub investigation: Option<&'a str>,
}

/// The row of an input. The reads of a queue are numbered, also over a change of its owner, and an input takes the place
/// of its read. So one that comes back from the archive late still goes before the reads that came after it.
pub fn place(revision: Option<&CaptureRevision>) -> Result<i64> {
    let place = |CaptureRevision { owner_epoch, sequence, .. }: &CaptureRevision| {
        let (epoch, sequence) = (owner_epoch.parse::<i64>().ok()?, sequence.parse::<u32>().ok()?);
        epoch.checked_mul(1 << u32::BITS)?.checked_add(sequence.into())
    };
    revision.and_then(place).ok_or_else(|| locate_error!(integrity()))
}

/// Holds a sample until its diagnosis is written.
pub const INPUT_OWNER: &str = "input:";

/// Only local commit can retain the sealed connection proof. Recovery cannot assign a route.
pub fn enroll_input(tx: &CaptureTx<'_>, input: NewInput<'_>, local_manifest: Option<&[u8]>) -> Result<()> {
    let place = place(input.revision)?;
    let NewInput { observation_id, version, parent_json, source_json, connection, investigation, .. } = input;
    let charge = input_metadata_charge(
        parent_json,
        source_json,
        connection,
        investigation,
        local_manifest.map_or(0, |bytes| bytes.len() as u64),
    )?;
    tx.db()
        .execute(
            "INSERT INTO diagnostic_inputs(observation_id,controller_version,parent_json,source_json,connection,
          acknowledged,restored_json,charged_bytes,lineage_json,local_manifest,rowid)
         VALUES(?1,?2,?3,?4,?5,0,NULL,?6,?7,?8,?9)",
            params![
                observation_id,
                version,
                parent_json,
                source_json,
                connection,
                capture_journal::bytes_to_sql(charge)?,
                investigation,
                local_manifest,
                place
            ],
        )
        .map_err(failed_here!())?;
    capture_journal::pin(tx, &format!("{INPUT_OWNER}{observation_id}"), observation_id)
}
pub struct PendingStep {
    pub input_id: String,
    pub scope: String,
    pub expected: Option<String>,
    pub update: String,
    pub update_digest: String,
}

pub fn pending_step(conn: &JournalRead<'_>, id: &str) -> Result<PendingStep> {
    let (input_id, scope, expected, update, update_digest): (String, String, Option<String>, String, String) = conn.db()
        .query_row(
            "SELECT input_id,controller_key,expected_head,update_json,update_digest FROM diagnostic_steps WHERE observation_id=?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        )
        .map_err(failed_here!())?;
    Ok(PendingStep { input_id, scope, expected, update, update_digest })
}
/// `broken_rule` is why the diagnosis could use nothing of its input.
pub fn complete_step(
    tx: &CaptureTx<'_>,
    input_id: &str,
    version: u32,
    result: &DiagnosticCaptureRef,
    broken_rule: Option<&str>,
) -> Result<()> {
    let acknowledged = tx.db()
        .execute(
            "UPDATE diagnostic_inputs SET acknowledged=1,evidence_only=0,broken_rule=?3 WHERE observation_id=?1 AND controller_version=?2",
            params![input_id, version, broken_rule],
        )
        .map_err(failed_here!())?;
    if acknowledged != 1 {
        return Err(locate_error!(integrity()));
    }
    capture_journal::unpin_owner(tx, &format!("{INPUT_OWNER}{input_id}"))?;
    let completed = tx
        .db()
        .execute(
            "UPDATE diagnostic_steps SET result_json=?1 WHERE observation_id=?2 AND result_json IS NULL",
            params![encode(result)?, result.capture.observation_id],
        )
        .map_err(failed_here!())?;
    if completed != 1 {
        return Err(locate_error!(integrity()));
    }
    Ok(())
}
