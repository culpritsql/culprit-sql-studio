//! A missing, cached and pending input have different authority even with identical bodies.
use super::*;
use culprit_model::valid_digest;
pub(crate) struct StoredDiagnosticInput {
    pub parent: String,
    pub source: String,
    connection: String,
    pub restored: Option<String>,
    pub checksum: Option<String>,
    pub evidence_only: bool,
    pub investigation: Option<String>,
    charged_bytes: i64,
    history_bytes: i64,
}

impl StoredDiagnosticInput {
    /// A cached body augments the retained history witness, even if the body arrived from a different store.
    pub(crate) fn metadata_charge(&self) -> Result<u64> {
        let metadata =
            input_metadata_charge(&self.parent, &self.source, &self.connection, self.investigation.as_deref())?;
        let charge = metadata
            .checked_add(capture_journal::bytes_from_sql(self.history_bytes)?)
            .ok_or_else(|| locate_error!(problem(OutboxProblem::Capacity)))?;
        if charge != capture_journal::bytes_from_sql(self.charged_bytes)? {
            return Err(locate_error!(integrity()));
        }
        Ok(charge)
    }
}

pub(crate) struct StoredDiagnosticAcknowledgement {
    pub parent: String,
    pub source: String,
    pub controller_version: u32,
    pub acknowledged: bool,
    pub evidence_only: bool,
    pub investigation: Option<String>,
}

pub(crate) struct DiagnosticInputContents {
    pub parent: String,
    pub source: String,
    pub connection: String,
    pub version: u32,
    pub restored: Option<String>,
    pub checksum: Option<String>,
    pub investigation: Option<String>,
    pub original_history: Option<String>,
}

pub(crate) fn acknowledgement(conn: &JournalRead<'_>, id: &str) -> Result<Option<StoredDiagnosticAcknowledgement>> {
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
pub(crate) fn next_input(conn: &JournalRead<'_>, controller_version: u32) -> Result<Option<String>> {
    conn.db().query_row(
                "SELECT observation_id FROM diagnostic_inputs WHERE acknowledged=0 AND controller_version=?1 ORDER BY rowid LIMIT 1",
                [controller_version],
                |row| row.get(0),
            )
            .optional()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}
pub(crate) fn contents(conn: &JournalRead<'_>, id: &str) -> Result<Option<DiagnosticInputContents>> {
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
pub(crate) fn active_checkpoint(conn: &JournalRead<'_>, key: &str) -> Result<Option<(String, String)>> {
    conn.db()
        .query_row(
            "SELECT observation_id,checkpoint_json FROM diagnostic_heads WHERE controller_key=?1",
            [key],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}
pub(crate) fn saved_checkpoint(conn: &JournalRead<'_>, key: &str) -> Result<Option<(String, String)>> {
    conn.db()
        .query_row("SELECT capture_json,checkpoint_json FROM diagnostic_heads WHERE controller_key=?1", [key], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .optional()
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}
pub(crate) fn retained_input(conn: &JournalRead<'_>, id: &str) -> Result<Option<StoredDiagnosticInput>> {
    conn.db().query_row(
        "SELECT parent_json,source_json,restored_json,restored_sha,evidence_only,lineage_json,charged_bytes,connection,
                        coalesce(length(CAST(original_history_json AS BLOB)),0)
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
            })
        },
    )
    .optional()
    .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}
pub(crate) struct RestoredBody<'a> {
    pub metadata: NewInput<'a>,
    pub encoded: &'a str,
    pub checksum: &'a str,
    pub evidence_only: bool,
    pub augment: bool,
    pub charge: u64,
}
pub(crate) fn restore_input(tx: &CaptureTx<'_>, body: RestoredBody<'_>) -> Result<()> {
    let RestoredBody { metadata, encoded, checksum, evidence_only, augment, charge } = body;
    if augment {
        tx.db().execute(
            "UPDATE diagnostic_inputs SET restored_json=?1,charged_bytes=?2,restored_sha=?4 WHERE observation_id=?3",
            params![encoded, capture_journal::bytes_to_sql(charge)?, metadata.observation_id, checksum],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    } else {
        tx.db().execute(
                    "INSERT INTO diagnostic_inputs(observation_id,controller_version,parent_json,source_json,connection,acknowledged,restored_json,charged_bytes,restored_sha,evidence_only,lineage_json) VALUES(?1,?2,?3,?4,?5,?9,?6,?7,?8,?9,?10)",
                    params![
                        metadata.observation_id,
                        metadata.version,
                        metadata.parent_json,
                        metadata.source_json,
                        metadata.connection,
                        encoded,
                        capture_journal::bytes_to_sql(charge)?,
                        checksum,
                        evidence_only,
                        metadata.investigation
                    ],
                )
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    }
    if !evidence_only {
        admit_pending_input(tx, metadata.observation_id)?;
    }
    Ok(())
}
pub(crate) fn admit_pending_input(tx: &CaptureTx<'_>, id: &str) -> Result<()> {
    tx.db()
        .execute(
            "UPDATE diagnostic_inputs SET acknowledged=0,evidence_only=0 WHERE observation_id=?1 AND evidence_only=1",
            [id],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    Ok(())
}
pub(crate) struct CheckpointPage<E> {
    pub checkpoints: Vec<DiagnosticCheckpoint<E>>,
    pub next_cursor: Option<String>,
}
pub(crate) fn checkpoint_page<E: CheckpointEpisode + serde::de::DeserializeOwned>(
    conn: &JournalRead<'_>,
    version: u32,
    cursor: Option<&str>,
    limit: u32,
) -> Result<CheckpointPage<E>> {
    if version == 0 || !(1..=128).contains(&limit) {
        return Err(locate_error!(problem(OutboxProblem::InvalidLimits)));
    }
    let after = match cursor {
        Some(value) if valid_digest(value) => value,
        None => "",
        _ => return Err(locate_error!(integrity())),
    };

    let mut query = conn.db()
                .prepare(
                    "SELECT controller_key,checkpoint_json FROM diagnostic_heads WHERE controller_key>?1 AND controller_version=?3 ORDER BY controller_key LIMIT ?2",
                )
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let mut rows = query
        .query(params![after, limit + 1, version])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let mut checkpoints = Vec::new();
    let mut last = None;
    let mut more = false;
    while let Some(row) =
        rows.next().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
    {
        let key: String =
            row.get(0).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let json: String =
            row.get(1).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let checkpoint: DiagnosticCheckpoint<E> =
            serde_json::from_str(&json).map_err(|_| locate_error!(integrity()))?;
        if json.len() > MAX_CHECKPOINT_BYTES || !checkpoint.is_valid() || checkpoint.key()? != key {
            return Err(locate_error!(integrity()));
        }
        if checkpoints.len() == limit as usize {
            more = true;
            break;
        }
        last = Some(key);
        if checkpoint.controller_version != version {
            return Err(locate_error!(integrity()));
        }
        checkpoints.push(checkpoint);
    }
    Ok(CheckpointPage { checkpoints, next_cursor: if more { last } else { None } })
}
