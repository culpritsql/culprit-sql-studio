//! Idempotent publication of a derived diagnosis and its retained-original references.
use super::repository as capture_journal;
use super::*;
use culprit_model::CaptureIdentity;
use culprit_protocol::DiagnosticCaptureRef;

pub(crate) struct StoredOutput {
    pub observation_id: String,
    pub output_digest: String,
    pub receipt: Option<String>,
}

pub(crate) fn enroll(
    tx: &CaptureTx<'_>,
    retry: Option<String>,
    identity: &CaptureIdentity,
    analysis_id: &str,
    primary_id: &str,
    output_digest: &str,
) -> Result<()> {
    if let Some(id) = retry {
        let removed = tx
            .db()
            .execute("DELETE FROM synthesized_outputs WHERE observation_id=?1 AND result_json IS NULL", [id])
            .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
        if removed != 1 {
            return Err(locate_error!(integrity()));
        }
    }
    tx.db().execute(
        "INSERT INTO synthesized_outputs(analysis_id,primary_observation_id,observation_id,output_digest,result_json)
         VALUES(?1,?2,?3,?4,NULL)",
        params![analysis_id, primary_id, identity.observation_id, output_digest],
    )
    .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    Ok(())
}

pub(crate) fn started(conn: &JournalRead<'_>, primary: &str) -> Result<bool> {
    conn.db()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM synthesized_outputs WHERE primary_observation_id=?1)",
            [primary],
            |row| row.get(0),
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}
pub(crate) fn lookup(conn: &JournalRead<'_>, analysis_id: &str) -> Result<Option<StoredOutput>> {
    conn.db()
        .query_row(
            "SELECT observation_id,output_digest,result_json FROM synthesized_outputs WHERE analysis_id=?1",
            [analysis_id],
            |row| Ok(StoredOutput { observation_id: row.get(0)?, output_digest: row.get(1)?, receipt: row.get(2)? }),
        )
        .optional()
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}
pub(crate) fn receipt(conn: &JournalRead<'_>, analysis_id: &str) -> Result<String> {
    conn.db()
        .query_row("SELECT result_json FROM synthesized_outputs WHERE analysis_id=?1", [analysis_id], |row| row.get(0))
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}
pub(crate) fn complete(tx: &CaptureTx<'_>, analysis_id: &str, receipt: &DiagnosticCaptureRef) -> Result<()> {
    let updated = tx.db().execute(
        "UPDATE synthesized_outputs SET result_json=?1 WHERE analysis_id=?2 AND observation_id=?3 AND result_json IS NULL",
        params![capture_journal::encode(receipt)?, analysis_id, receipt.capture.observation_id],
    ).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if updated != 1 {
        return Err(locate_error!(integrity()));
    }
    Ok(())
}
/// Once the primary is removed it cannot be re-enrolled. The one in-flight output still owns
/// its replay receipt until the archive acknowledges that output.
pub(crate) fn retire_primary(tx: &CaptureTx<'_>, primary_id: &str) -> Result<()> {
    let unfinished = capture_journal::selection::unfinished_id(tx)?;
    tx.db()
        .execute(
            "DELETE FROM synthesized_outputs WHERE primary_observation_id=?1 AND observation_id IS NOT ?2",
            params![primary_id, unfinished],
        )
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    Ok(())
}

pub(crate) fn primary_for_output(tx: &CaptureTx<'_>, output_id: &str) -> Result<Option<String>> {
    tx.db()
        .query_row(
            "SELECT primary_observation_id FROM synthesized_outputs WHERE observation_id=?1",
            [output_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| journal_failure(locate_error!(storage()), &error))
}

pub(crate) fn retire_output(tx: &CaptureTx<'_>, output_id: &str) -> Result<()> {
    tx.db()
        .execute("DELETE FROM synthesized_outputs WHERE observation_id=?1", [output_id])
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    Ok(())
}

fn integrity() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

pub(crate) fn charged_bytes(conn: &JournalRead<'_>) -> Result<u64> {
    let bytes: i64 = conn.db().query_row(
        "SELECT coalesce(sum(length(CAST(analysis_id AS BLOB))+length(CAST(primary_observation_id AS BLOB))+length(CAST(observation_id AS BLOB))+length(CAST(output_digest AS BLOB))+length(CAST(coalesce(result_json,'') AS BLOB))+128),0) FROM synthesized_outputs",
        [], |row| row.get(0),
    ).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    capture_journal::bytes_from_sql(bytes)
}

pub(crate) const SCHEMA: &str = "
CREATE TABLE synthesized_outputs(analysis_id TEXT PRIMARY KEY,primary_observation_id TEXT NOT NULL,observation_id TEXT NOT NULL UNIQUE,output_digest TEXT NOT NULL,result_json TEXT);
";
