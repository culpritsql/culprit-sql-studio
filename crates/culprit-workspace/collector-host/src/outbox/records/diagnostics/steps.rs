//! A reservation and its replay key must succeed or fail together.
use super::*;
pub(crate) struct StoredDiagnosticStep {
    pub id: String,
    pub update_digest: String,
    pub result: Option<String>,
}

pub(crate) struct NewStep<'a> {
    pub input_id: &'a str,
    pub scope: &'a str,
    pub expected_head: Option<&'a str>,
    pub step_id: &'a str,
    pub encoded_update: &'a str,
    pub replay_digest: &'a str,
}

pub(crate) fn enroll_step(
    tx: &CaptureTx<'_>,
    retry: Option<String>,
    identity: &CaptureIdentity,
    step: NewStep<'_>,
) -> Result<()> {
    if let Some(id) = retry {
        let removed = tx
            .db()
            .execute("DELETE FROM diagnostic_steps WHERE observation_id=?1 AND result_json IS NULL", [id])
            .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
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
    .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    Ok(())
}

pub(crate) fn existing_step(
    conn: &JournalRead<'_>,
    input_id: &str,
    step_id: &str,
) -> Result<Option<StoredDiagnosticStep>> {
    conn.db()
        .query_row(
            "SELECT observation_id,update_digest,result_json FROM diagnostic_steps WHERE input_id=?1 AND step_id=?2",
            params![input_id, step_id],
            |row| Ok(StoredDiagnosticStep { id: row.get(0)?, update_digest: row.get(1)?, result: row.get(2)? }),
        )
        .optional()
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}
pub(crate) fn acknowledged(conn: &JournalRead<'_>, input_id: &str, version: u32) -> Result<bool> {
    conn.db()
        .query_row(
            "SELECT acknowledged FROM diagnostic_inputs WHERE observation_id=?1 AND controller_version=?2",
            params![input_id, version],
            |row| row.get(0),
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}
pub(crate) struct NewInput<'a> {
    pub observation_id: &'a str,
    pub version: u32,
    pub parent_json: &'a str,
    pub source_json: &'a str,
    pub connection: &'a str,
    pub investigation: Option<&'a str>,
}

pub(crate) fn enroll_input(tx: &CaptureTx<'_>, input: NewInput<'_>) -> Result<()> {
    let NewInput { observation_id, version, parent_json, source_json, connection, investigation } = input;
    let charge = input_metadata_charge(parent_json, source_json, connection, investigation)?;
    tx.db().execute("INSERT INTO diagnostic_inputs(observation_id,controller_version,parent_json,source_json,connection,acknowledged,restored_json,charged_bytes,lineage_json) VALUES(?1,?2,?3,?4,?5,0,NULL,?6,?7)",
            params![observation_id, version, parent_json, source_json, connection, capture_journal::bytes_to_sql(charge)?, investigation]).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    capture_journal::pin(tx, &format!("input:{observation_id}"), observation_id)
}
pub(crate) struct PendingStep {
    pub input_id: String,
    pub scope: String,
    pub expected: Option<String>,
    pub update: String,
    pub update_digest: String,
}

pub(crate) fn pending_step(conn: &JournalRead<'_>, id: &str) -> Result<PendingStep> {
    let (input_id, scope, expected, update, update_digest): (String, String, Option<String>, String, String) = conn.db()
        .query_row(
            "SELECT input_id,controller_key,expected_head,update_json,update_digest FROM diagnostic_steps WHERE observation_id=?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    Ok(PendingStep { input_id, scope, expected, update, update_digest })
}
pub(crate) fn require_head(conn: &JournalRead<'_>, scope: &str, expected: Option<String>) -> Result<()> {
    let current: Option<String> = conn
        .db()
        .query_row("SELECT observation_id FROM diagnostic_heads WHERE controller_key=?1", [scope], |row| row.get(0))
        .optional()
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if current != expected {
        return Err(locate_error!(DeliveryProblem::Conflict.error()));
    }
    Ok(())
}
pub(crate) fn complete_step(
    tx: &CaptureTx<'_>,
    input_id: &str,
    version: u32,
    result: &DiagnosticCaptureRef,
) -> Result<()> {
    let acknowledged = tx.db()
        .execute(
            "UPDATE diagnostic_inputs SET acknowledged=1,evidence_only=0 WHERE observation_id=?1 AND controller_version=?2",
            params![input_id, version],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if acknowledged != 1 {
        return Err(locate_error!(integrity()));
    }
    capture_journal::unpin_owner(tx, &format!("input:{input_id}"))?;
    let completed = tx
        .db()
        .execute(
            "UPDATE diagnostic_steps SET result_json=?1 WHERE observation_id=?2 AND result_json IS NULL",
            params![encode(result)?, result.capture.observation_id],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if completed != 1 {
        return Err(locate_error!(integrity()));
    }
    Ok(())
}
