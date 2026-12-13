//! A missing, cached and pending input have different authority even with identical bodies.
use super::*;
struct StoredDiagnosticInput {
    parent: String,
    source: String,
    connection: String,
    version: u32,
    restored: Option<String>,
    checksum: Option<String>,
    evidence_only: bool,
    investigation: Option<String>,
    charged_bytes: i64,
    history_bytes: i64,
}

impl StoredDiagnosticInput {
    /// Retained metadata includes the original connection alias and any reconciled history.
    /// A replay must account for each persisted copy even when the body is already present.
    fn verified_charge(&self) -> Result<u64> {
        let metadata =
            input_metadata_charge(&self.parent, &self.source, &self.connection, self.investigation.as_deref())?;
        let charge = metadata
            .checked_add(capture_journal::bytes_from_sql(self.history_bytes)?)
            .and_then(|bytes| bytes.checked_add(self.restored.as_ref().map_or(0, |rows| rows.len() as u64)))
            .ok_or_else(|| locate_error!(capacity()))?;
        if charge != capture_journal::bytes_from_sql(self.charged_bytes)?
            || self.restored.is_some() != self.checksum.is_some()
        {
            return Err(locate_error!(integrity()));
        }
        Ok(charge)
    }
}

pub struct StoredDiagnosticAcknowledgement {
    pub parent: String,
    pub source: String,
    pub controller_version: u32,
    pub acknowledged: bool,
    pub evidence_only: bool,
    pub investigation: Option<String>,
}

pub struct DiagnosticInputContents {
    pub parent: String,
    pub source: String,
    pub connection: String,
    pub version: u32,
    pub restored: Option<String>,
    pub checksum: Option<String>,
    pub investigation: Option<String>,
    pub original_history: Option<String>,
}

pub fn acknowledgement(conn: &JournalRead<'_>, id: &str) -> Result<Option<StoredDiagnosticAcknowledgement>> {
    conn.db().query_row(
                "SELECT parent_json,source_json,controller_version,acknowledged,evidence_only,lineage_json FROM diagnostic_inputs WHERE observation_id=?1",
                [id],
                |row| Ok(StoredDiagnosticAcknowledgement {
                    parent: row.get(0)?, source: row.get(1)?, controller_version: row.get(2)?,
                    acknowledged: row.get(3)?, evidence_only: row.get(4)?,
                    investigation: row.get(5)?,
                }),
            )
            .optional()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}
pub fn next_input(conn: &JournalRead<'_>, controller_version: u32) -> Result<Option<String>> {
    conn.db().query_row(
                "SELECT observation_id FROM diagnostic_inputs WHERE acknowledged=0 AND controller_version=?1 ORDER BY rowid LIMIT 1",
                [controller_version],
                |row| row.get(0),
            )
            .optional()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}
pub fn contents(conn: &JournalRead<'_>, id: &str) -> Result<Option<DiagnosticInputContents>> {
    conn.db().query_row(
                    "SELECT parent_json,source_json,connection,controller_version,restored_json,restored_sha,lineage_json,original_history_json FROM diagnostic_inputs WHERE observation_id=?1",
                    [id],
                    |row| Ok(DiagnosticInputContents {
                        parent: row.get(0)?, source: row.get(1)?, connection: row.get(2)?, version: row.get(3)?,
                        restored: row.get(4)?, checksum: row.get(5)?, investigation: row.get(6)?, original_history: row.get(7)?,
                    }),
                )
                .optional()
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}
fn retained_input(conn: &JournalRead<'_>, id: &str) -> Result<Option<StoredDiagnosticInput>> {
    conn.db().query_row(
        "SELECT parent_json,source_json,restored_json,restored_sha,evidence_only,lineage_json,charged_bytes,connection,
                        coalesce(octet_length(original_history_json),0),controller_version
                 FROM diagnostic_inputs WHERE observation_id=?1",
        [id],
        |row| {
            Ok(StoredDiagnosticInput {
                parent: row.get(0)?,
                source: row.get(1)?,
                restored: row.get(2)?,
                checksum: row.get(3)?,
                evidence_only: row.get(4)?,
                investigation: row.get(5)?,
                charged_bytes: row.get(6)?,
                connection: row.get(7)?,
                history_bytes: row.get(8)?,
                version: row.get(9)?,
            })
        },
    )
    .optional()
    .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}
pub struct RestoredBody<'a> {
    pub metadata: NewInput<'a>,
    pub encoded: &'a str,
    pub checksum: &'a str,
    pub evidence_only: bool,
}

/// Verify existing ownership, recover a body and re-admit pending work under one write transaction.
/// The native adapter verifies the typed receipt and source. Host owns the row, version and byte charge.
pub fn restore_input(
    tx: &CaptureTx<'_>,
    lifecycle: crate::outbox::StoreLifecycle,
    body: RestoredBody<'_>,
    verify_native: impl FnOnce(&str, &str) -> Result<()>,
) -> Result<()> {
    let RestoredBody { metadata, encoded, checksum, evidence_only } = body;
    let id = metadata.observation_id;
    let Some(stored) = retained_input(tx, id)? else {
        if lifecycle.has_epoch() && !evidence_only {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        return insert_restored(tx, metadata, encoded, checksum, evidence_only);
    };
    if stored.version != metadata.version || stored.investigation.as_deref() != metadata.investigation {
        return Err(locate_error!(integrity()));
    }
    verify_native(&stored.parent, &stored.source)?;
    let previous = stored.verified_charge()?;
    if let Some(rows) = &stored.restored {
        if rows != encoded || stored.checksum.as_deref() != Some(checksum) {
            return Err(locate_error!(integrity()));
        }
    } else {
        let charge = previous.checked_add(encoded.len() as u64).ok_or_else(|| locate_error!(capacity()))?;
        let updated = tx
            .db()
            .execute(
                "UPDATE diagnostic_inputs SET restored_json=?1,charged_bytes=?2,restored_sha=?3
             WHERE observation_id=?4 AND controller_version=?5 AND restored_json IS NULL",
                params![encoded, capture_journal::bytes_to_sql(charge)?, checksum, id, metadata.version],
            )
            .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
        if updated != 1 {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
    }
    if !evidence_only && stored.evidence_only {
        let updated = tx
            .db()
            .execute(
                "UPDATE diagnostic_inputs SET acknowledged=0,evidence_only=0
             WHERE observation_id=?1 AND controller_version=?2 AND evidence_only=1",
                params![id, metadata.version],
            )
            .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
        if updated != 1 {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
    }
    Ok(())
}

fn insert_restored(
    tx: &CaptureTx<'_>,
    metadata: NewInput<'_>,
    encoded: &str,
    checksum: &str,
    evidence_only: bool,
) -> Result<()> {
    let NewInput { observation_id, version, parent_json, source_json, connection, investigation } = metadata;
    let charge = input_metadata_charge(parent_json, source_json, connection, investigation)?
        .checked_add(encoded.len() as u64)
        .ok_or_else(|| locate_error!(capacity()))?;
    tx.db()
        .execute(
            "INSERT INTO diagnostic_inputs(observation_id,controller_version,parent_json,source_json,connection,
         acknowledged,restored_json,charged_bytes,restored_sha,evidence_only,lineage_json)
         VALUES(?1,?2,?3,?4,?5,?9,?6,?7,?8,?9,?10)",
            params![
                observation_id,
                version,
                parent_json,
                source_json,
                connection,
                encoded,
                capture_journal::bytes_to_sql(charge)?,
                checksum,
                evidence_only,
                investigation
            ],
        )
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    Ok(())
}
