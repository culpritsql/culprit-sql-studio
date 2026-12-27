//! A missing, cached and pending input have different authority even with identical bodies.
use super::*;

/// So many are looked at for one read. That is more than half an hour of a poll every few seconds.
const MAX_OPENINGS: u32 = 512;
const OPENINGS: &str = "SELECT source_json FROM diagnostic_inputs
     WHERE connection=?1 AND (acknowledged=0 OR opened=1)
     ORDER BY opened DESC,rowid DESC LIMIT ?2";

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
    local_manifest_bytes: i64,
}

impl StoredDiagnosticInput {
    /// Retained metadata includes the original connection alias and any reconciled history.
    /// A replay must account for each persisted copy even when the body is already present.
    fn verified_charge(&self) -> Result<u64> {
        let metadata = input_metadata_charge(
            &self.parent,
            &self.source,
            &self.connection,
            self.investigation.as_deref(),
            capture_journal::bytes_from_sql(self.local_manifest_bytes)?,
        )?;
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

/// Local attribution survives archive eviction only while the diagnostic input is retained.
/// A recovery-only insert has no saved-connection authority.
pub struct SavedInputManifest {
    pub parent: DiagnosticCaptureRef,
    pub bytes: Vec<u8>,
}

pub fn saved_input_manifest(conn: &JournalRead<'_>, id: &str) -> Result<Option<SavedInputManifest>> {
    use culprit_collector::collection_files::MAX_MANIFEST_BYTES;
    let row = conn
        .db()
        .query_row(
            "SELECT parent_json,substr(local_manifest,1,?2) FROM diagnostic_inputs
         WHERE observation_id=?1 AND local_manifest IS NOT NULL",
            params![id, capture_journal::bytes_to_sql(MAX_MANIFEST_BYTES as u64 + 1)?],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()
        .map_err(failed_here!())?;
    let Some((parent, bytes)) = row else { return Ok(None) };
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(locate_error!(integrity()));
    }
    let parent: DiagnosticCaptureRef = capture_journal::decode(&parent)?;
    if parent.capture.observation_id != id || !parent.is_valid() {
        return Err(locate_error!(integrity()));
    }
    Ok(Some(SavedInputManifest { parent, bytes }))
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
            .map_err(failed_here!())
}
/// The rule that kept the diagnosis of this input from using anything of it.
pub fn broken_rule(conn: &JournalRead<'_>, id: &str) -> Result<Option<String>> {
    conn.db()
        .query_row("SELECT broken_rule FROM diagnostic_inputs WHERE observation_id=?1", [id], |row| row.get(0))
        .optional()
        .map(Option::flatten)
        .map_err(failed_here!())
}
/// Each connection watches one database, and each database keeps one checkpoint.
pub fn waiting_connections(conn: &JournalRead<'_>, controller_version: u32) -> Result<u32> {
    conn.db()
        .query_row(
            "SELECT count(DISTINCT connection) FROM diagnostic_inputs WHERE acknowledged=0 AND controller_version=?1",
            [controller_version],
            |row| row.get(0),
        )
        .map_err(failed_here!())
}
/// The diagnosis that a discarded capture owed is never made, and later ones no longer look back at it. A diagnosis
/// that was itself damaged is made again.
pub fn discard(tx: &CaptureTx<'_>, id: &str) -> Result<()> {
    capture_journal::unpin_owner(tx, &format!("{INPUT_OWNER}{id}"))?;
    capture_journal::pins::unpin_from(tx, INPUT_OWNER, id)?;
    capture_journal::unpin_owner(tx, &format!("original-history:{id}"))?;
    for unfinished in [
        "DELETE FROM diagnostic_inputs WHERE observation_id=?1 AND acknowledged=0",
        "DELETE FROM diagnostic_steps WHERE observation_id=?1 AND result_json IS NULL",
    ] {
        tx.db().execute(unfinished, [id]).map_err(failed_here!())?;
    }
    super::hours::discard_hours(tx, id)?;
    super::cases::discard_later_read(tx, id)
}
pub fn is_restored(conn: &JournalRead<'_>, id: &str) -> Result<bool> {
    conn.db()
        .query_row("SELECT restored_json IS NOT NULL FROM diagnostic_inputs WHERE observation_id=?1", [id], |row| {
            row.get(0)
        })
        .optional()
        .map(|restored| restored.unwrap_or(false))
        .map_err(failed_here!())
}
/// Incidents began with these captures.
pub fn opened_incidents<'a>(tx: &CaptureTx<'_>, captures: impl IntoIterator<Item = &'a str>) -> Result<()> {
    for id in captures {
        tx.db()
            .execute("UPDATE diagnostic_inputs SET opened=1 WHERE observation_id=?1", [id])
            .map_err(failed_here!())?;
    }
    Ok(())
}
/// The sources of the captures of this connection with which incidents began, and of those that nobody has diagnosed yet,
/// because an incident can turn out to have begun with one. The newest come first in both. Such a capture is here for as
/// long as its incident is open or an analysis of it waits.
pub fn openings(conn: &JournalRead<'_>, connection: &str) -> Result<Vec<String>> {
    let mut query = conn.db().prepare_cached(OPENINGS).map_err(failed_here!())?;
    query
        .query_map(params![connection, MAX_OPENINGS], |row| row.get(0))
        .map_err(failed_here!())?
        .collect::<rusqlite::Result<_>>()
        .map_err(failed_here!())
}
/// The oldest pending input behind this position, with its own.
pub fn next_input(conn: &JournalRead<'_>, controller_version: u32, after: i64) -> Result<Option<(i64, String)>> {
    conn.db()
        .query_row(
            "SELECT rowid,observation_id FROM diagnostic_inputs WHERE acknowledged=0 AND controller_version=?1 AND rowid>?2
             ORDER BY rowid LIMIT 1",
            params![controller_version, after],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(failed_here!())
}
/// The earlier incidents of an input belong to its own diagnosis. Afterwards nothing holds them here any more, and nobody
/// who reads this input again needs them.
pub fn contents(conn: &JournalRead<'_>, id: &str) -> Result<Option<DiagnosticInputContents>> {
    conn.db()
        .query_row(
            "SELECT parent_json,source_json,connection,controller_version,restored_json,restored_sha,lineage_json,
             CASE WHEN acknowledged=0 THEN original_history_json END
             FROM diagnostic_inputs WHERE observation_id=?1",
            [id],
            |row| {
                Ok(DiagnosticInputContents {
                    parent: row.get(0)?,
                    source: row.get(1)?,
                    connection: row.get(2)?,
                    version: row.get(3)?,
                    restored: row.get(4)?,
                    checksum: row.get(5)?,
                    investigation: row.get(6)?,
                    original_history: row.get(7)?,
                })
            },
        )
        .optional()
        .map_err(failed_here!())
}
fn retained_input(conn: &JournalRead<'_>, id: &str) -> Result<Option<StoredDiagnosticInput>> {
    conn.db().query_row(
        "SELECT parent_json,source_json,restored_json,restored_sha,evidence_only,lineage_json,charged_bytes,connection,
                        coalesce(octet_length(original_history_json),0),controller_version,coalesce(octet_length(local_manifest),0)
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
                local_manifest_bytes: row.get(10)?,
            })
        },
    )
    .optional()
    .map_err(failed_here!())
}
pub struct RestoredBody<'a> {
    pub metadata: NewInput<'a>,
    pub encoded: &'a str,
    pub checksum: &'a str,
    pub evidence_only: bool,
}

/// Verify existing ownership, recover a body and re-admit pending work under one write transaction. Returns the bytes
/// that it charged. The native adapter verifies the typed receipt and source. Host owns the row, version and byte charge.
pub fn restore_input(
    tx: &CaptureTx<'_>,
    lifecycle: crate::outbox::StoreLifecycle,
    body: RestoredBody<'_>,
    verify_native: impl FnOnce(&str, &str) -> Result<()>,
) -> Result<u64> {
    let RestoredBody { metadata, encoded, checksum, evidence_only } = body;
    let id = metadata.observation_id;
    let Some(stored) = retained_input(tx, id)? else {
        if !lifecycle.allows_restoration() && !evidence_only {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        return insert_restored(tx, metadata, encoded, checksum, evidence_only);
    };
    if stored.version != metadata.version || stored.investigation.as_deref() != metadata.investigation {
        return Err(locate_error!(integrity()));
    }
    verify_native(&stored.parent, &stored.source)?;
    let previous = stored.verified_charge()?;
    let mut added = 0;
    if let Some(rows) = &stored.restored {
        if rows != encoded || stored.checksum.as_deref() != Some(checksum) {
            return Err(locate_error!(integrity()));
        }
    } else {
        added = encoded.len() as u64;
        let charge = previous.checked_add(added).ok_or_else(|| locate_error!(capacity()))?;
        let updated = tx
            .db()
            .execute(
                "UPDATE diagnostic_inputs SET restored_json=?1,charged_bytes=?2,restored_sha=?3
             WHERE observation_id=?4 AND controller_version=?5 AND restored_json IS NULL",
                params![encoded, capture_journal::bytes_to_sql(charge)?, checksum, id, metadata.version],
            )
            .map_err(failed_here!())?;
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
            .map_err(failed_here!())?;
        if updated != 1 {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
    }
    Ok(added)
}

fn insert_restored(
    tx: &CaptureTx<'_>,
    metadata: NewInput<'_>,
    encoded: &str,
    checksum: &str,
    evidence_only: bool,
) -> Result<u64> {
    let place = place(metadata.revision)?;
    let NewInput { observation_id, version, parent_json, source_json, connection, investigation, .. } = metadata;
    let charge = input_metadata_charge(parent_json, source_json, connection, investigation, 0)?
        .checked_add(encoded.len() as u64)
        .ok_or_else(|| locate_error!(capacity()))?;
    tx.db()
        .execute(
            "INSERT INTO diagnostic_inputs(observation_id,controller_version,parent_json,source_json,connection,
         acknowledged,restored_json,charged_bytes,restored_sha,evidence_only,lineage_json,rowid)
         VALUES(?1,?2,?3,?4,?5,?9,?6,?7,?8,?9,?10,?11)",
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
                investigation,
                place
            ],
        )
        .map_err(failed_here!())?;
    Ok(charge)
}

#[cfg(test)]
mod tests;
