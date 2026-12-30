//! Capture order is journal revision order. A caller supplies its bounded candidate set or cursor,
//! never a second copy of the sequence or a table name to join against.
use super::{
    CaptureIdentity, CaptureRevision, CaptureTx, CapturedRange, DiagnosticCaptureRef, JournalRead, OutboxCaptureState,
    OutboxProblem, TelemetryCollection, decode, encode, problem, valid_id,
};
use culprit_model::{Result, locate_error};
use rusqlite::{OptionalExtension, params};

/// Where a capture stands in its queue. A later one is greater.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Position {
    pub epoch: i64,
    pub sequence: i64,
}

impl Position {
    pub(super) fn identity(self, observation_id: String, outbox_id: &str) -> Result<CaptureIdentity> {
        if self.epoch <= 0 || self.sequence <= 0 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        Ok(CaptureIdentity {
            observation_id,
            revision: Some(CaptureRevision {
                outbox_id: outbox_id.into(),
                owner_epoch: self.epoch.to_string(),
                sequence: self.sequence.to_string(),
            }),
        })
    }
}

/// A journal pointer to an original. The reader still has to verify its manifest and artifacts.
pub(crate) struct ReadyEntry<D> {
    pub position: Position,
    pub collection: TelemetryCollection<D>,
    pub original: DiagnosticCaptureRef,
}

fn owner(conn: &JournalRead<'_>) -> Result<String> {
    conn.db().query_row("SELECT id FROM metadata", [], |row| row.get(0)).map_err(failed_here!())
}

fn reference(
    position: Position,
    observation_id: String,
    owner: &str,
    manifest_sha256: String,
    range: &str,
) -> Result<DiagnosticCaptureRef> {
    let range: CapturedRange = decode(range)?;
    Ok(DiagnosticCaptureRef {
        capture: position.identity(observation_id, owner)?,
        manifest_sha256: manifest_sha256.into(),
        source_scope_id: range.scope_id,
    })
}

/// What the queue itself calls one of its finished captures.
pub(crate) fn reference_of(conn: &JournalRead<'_>, observation_id: &str) -> Result<DiagnosticCaptureRef> {
    let query = "SELECT epoch,sequence,manifest_sha,range_json FROM captures
         WHERE observation_id=?1 AND manifest_sha IS NOT NULL AND range_json IS NOT NULL";
    let (position, manifest_sha256, range): (_, String, String) = conn
        .db()
        .query_row(query, [observation_id], |row| {
            Ok((Position { epoch: row.get(0)?, sequence: row.get(1)? }, row.get(2)?, row.get(3)?))
        })
        .optional()
        .map_err(failed_here!())?
        .ok_or_else(|| locate_error!(problem(OutboxProblem::MissingCapture)))?;
    reference(position, observation_id.into(), &owner(conn)?, manifest_sha256, &range)
}

/// The `+` lets SQLite begin at the position instead of sorting all that is ready.
pub(super) const READY_AFTER_QUERY: &str =
    "SELECT observation_id,epoch,sequence,collection,manifest_sha,range_json FROM captures
     WHERE +state=?1 AND (epoch,sequence)>(?2,?3) ORDER BY epoch,sequence LIMIT ?4";

pub(crate) fn visit_ready_after<D: serde::de::DeserializeOwned>(
    tx: &CaptureTx<'_>,
    after: Position,
    limit: u32,
    mut visit: impl FnMut(ReadyEntry<D>) -> Result<()>,
) -> Result<()> {
    let owner = owner(tx)?;
    let mut statement = tx.db().prepare_cached(READY_AFTER_QUERY).map_err(failed_here!())?;
    let rows = statement
        .query_map(params![encode(&OutboxCaptureState::Ready)?, after.epoch, after.sequence, limit], |row| {
            Ok((
                row.get::<_, String>(0)?,
                Position { epoch: row.get(1)?, sequence: row.get(2)? },
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
            ))
        })
        .map_err(failed_here!())?;
    for row in rows {
        let (id, position, collection, manifest_sha256, range) = row.map_err(failed_here!())?;
        let original = reference(position, id, &owner, manifest_sha256, &range)?;
        visit(ReadyEntry { position, collection: decode(&collection)?, original })?;
    }
    Ok(())
}

/// Missing originals sort first, so an orphan can be settled instead of waiting behind every new capture.
/// Candidates arrive in queue order to make ties between missing originals deterministic.
pub(crate) fn oldest_candidate(conn: &JournalRead<'_>, candidates: &[String]) -> Result<Option<String>> {
    if candidates.is_empty() {
        return Ok(None);
    }
    if candidates.iter().any(|id| !valid_id(id)) {
        return Err(locate_error!(problem(OutboxProblem::Integrity)));
    }
    conn.db()
        .query_row(
            "SELECT candidate.value FROM json_each(?1) AS candidate
         LEFT JOIN captures c ON c.observation_id=candidate.value
         ORDER BY c.epoch,c.sequence,candidate.key LIMIT 1",
            [encode(&candidates)?],
            |row| row.get(0),
        )
        .map(Some)
        .map_err(failed_here!())
}

/// Where these captures stand, without those of connections that none of the `others` is of.
pub(crate) fn positions_beside(
    conn: &JournalRead<'_>,
    candidates: &[String],
    others: &[String],
) -> Result<Vec<Position>> {
    let mut query = conn
        .db()
        .prepare_cached(
            "SELECT c.epoch,c.sequence FROM json_each(?1) AS candidate JOIN captures c ON c.observation_id=candidate.value
             WHERE c.connection IN (SELECT o.connection FROM captures o JOIN json_each(?2) AS other ON o.observation_id=other.value)",
        )
        .map_err(failed_here!())?;
    query
        .query_map(params![encode(&candidates)?, encode(&others)?], |row| {
            Ok(Position { epoch: row.get(0)?, sequence: row.get(1)? })
        })
        .map_err(failed_here!())?
        .collect::<rusqlite::Result<_>>()
        .map_err(failed_here!())
}

pub fn contains(conn: &JournalRead<'_>, id: &str) -> Result<bool> {
    conn.db()
        .query_row("SELECT EXISTS(SELECT 1 FROM captures WHERE observation_id=?1)", [id], |row| row.get(0))
        .map_err(failed_here!())
}

/// The single unfinished reservation retains its replay state even if the primary retires first.
pub(crate) fn unfinished_id(conn: &JournalRead<'_>) -> Result<Option<String>> {
    let mut statement =
        conn.db().prepare("SELECT observation_id FROM captures WHERE state=?1 LIMIT 2").map_err(failed_here!())?;
    let mut ids = statement
        .query_map([encode(&OutboxCaptureState::Capturing)?], |row| row.get::<_, String>(0))
        .map_err(failed_here!())?;
    let first = ids.next().transpose().map_err(failed_here!())?;
    if ids.next().transpose().map_err(failed_here!())?.is_some() {
        return Err(locate_error!(problem(OutboxProblem::Integrity)));
    }
    Ok(first)
}
