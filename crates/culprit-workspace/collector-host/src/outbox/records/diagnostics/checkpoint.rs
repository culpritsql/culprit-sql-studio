//! The checkpoint and the receipt for its exact capture form one durable controller head.
//! Every read verifies the stored bytes before decoding the episode set or releasing its pins.
use super::*;
use culprit_model::{Digest, valid_digest};
use culprit_protocol::{CheckpointEpisode, DiagnosticCheckpoint};
use serde::de::DeserializeOwned;

const HEADS: &str = "SELECT controller_key,controller_version,observation_id,checkpoint_json,capture_json,checksum FROM diagnostic_heads";

struct Head<'a> {
    scope: &'a str,
    version: u32,
    observation: &'a str,
    checkpoint: &'a str,
    capture: &'a str,
}

impl Head<'_> {
    fn checksum(&self) -> Result<Digest> {
        if self.checkpoint.len() > MAX_CHECKPOINT_BYTES || self.capture.len() > MAX_CHECKPOINT_BYTES {
            return Err(locate_error!(integrity()));
        }
        Digest::json(&("diagnostic-head-v1", self.scope, self.version, self.observation, self.checkpoint, self.capture))
            .map_err(|_| locate_error!(integrity()))
    }
}

pub fn replace_checkpoint<E: CheckpointEpisode + serde::Serialize>(
    tx: &CaptureTx<'_>,
    scope: &str,
    checkpoint: &DiagnosticCheckpoint<E>,
    receipt: &DiagnosticCaptureRef,
) -> Result<()> {
    if checkpoint.key()? != scope || !receipt.is_valid() {
        return Err(locate_error!(integrity()));
    }
    let head = Head {
        scope,
        version: checkpoint.controller_version,
        observation: &receipt.capture.observation_id,
        checkpoint: &encode(checkpoint)?,
        capture: &encode(receipt)?,
    };
    tx.db()
        .execute(
            "INSERT INTO diagnostic_heads VALUES(?1,?2,?3,?4,?5,?6)
         ON CONFLICT(controller_key) DO UPDATE SET controller_version=excluded.controller_version,
           observation_id=excluded.observation_id,checkpoint_json=excluded.checkpoint_json,
           capture_json=excluded.capture_json,checksum=excluded.checksum",
            params![
                head.scope,
                head.version,
                head.observation,
                head.checkpoint,
                head.capture,
                head.checksum()?.as_str()
            ],
        )
        .map_err(failed_here!())?;
    Ok(())
}

pub(super) struct VerifiedHead<'a> {
    pub scope: &'a str,
    version: u32,
    pub receipt: DiagnosticCaptureRef,
    body: &'a str,
}

impl<'a> VerifiedHead<'a> {
    fn read(row: &'a rusqlite::Row<'_>) -> Result<Self> {
        let text =
            |index: usize| row.get_ref(index).map_err(failed_here!())?.as_str().map_err(|_| locate_error!(integrity()));
        let head = Head {
            scope: text(0)?,
            version: row.get(1).map_err(|_| locate_error!(integrity()))?,
            observation: text(2)?,
            checkpoint: text(3)?,
            capture: text(4)?,
        };
        if head.checksum()?.as_str() != text(5)? {
            return Err(locate_error!(integrity()));
        }
        let receipt: DiagnosticCaptureRef = capture_journal::decode(head.capture)?;
        if !receipt.is_valid() || receipt.capture.observation_id != head.observation {
            return Err(locate_error!(integrity()));
        }
        Ok(VerifiedHead { scope: head.scope, version: head.version, receipt, body: head.checkpoint })
    }

    pub(super) fn checkpoint<E: CheckpointEpisode + DeserializeOwned>(&self) -> Result<DiagnosticCheckpoint<E>> {
        let checkpoint: DiagnosticCheckpoint<E> = capture_journal::decode(self.body)?;
        if checkpoint.controller_version != self.version || !checkpoint.key().is_ok_and(|scope| scope == self.scope) {
            return Err(locate_error!(integrity()));
        }
        Ok(checkpoint)
    }
}

/// SQL clauses are fixed by the journal. Native values always arrive as bound parameters.
pub(super) fn visit_heads(
    conn: &JournalRead<'_>,
    clause: &'static str,
    parameters: impl rusqlite::Params,
    mut visit: impl FnMut(VerifiedHead<'_>) -> Result<()>,
) -> Result<()> {
    let mut statement = conn.db().prepare(&format!("{HEADS} {clause}")).map_err(failed_here!())?;
    let mut rows = statement.query(parameters).map_err(failed_here!())?;
    while let Some(row) = rows.next().map_err(failed_here!())? {
        visit(VerifiedHead::read(row)?)?;
    }
    Ok(())
}

pub fn saved_checkpoint<E: CheckpointEpisode + DeserializeOwned>(
    conn: &JournalRead<'_>,
    key: &str,
) -> Result<Option<(DiagnosticCaptureRef, DiagnosticCheckpoint<E>)>> {
    let mut current = None;
    visit_heads(conn, "WHERE controller_key=?1", [key], |head| {
        let checkpoint = head.checkpoint()?;
        current = Some((head.receipt, checkpoint));
        Ok(())
    })?;
    Ok(current)
}

/// The databases with a saved checkpoint, see `diagnostic_checkpoint_key`. This reads none of their incidents.
pub fn checkpoint_keys(conn: &JournalRead<'_>, version: u32) -> Result<Vec<String>> {
    let keys = "SELECT controller_key FROM diagnostic_heads WHERE controller_version=?1 ORDER BY controller_key";
    let mut statement = conn.db().prepare(keys).map_err(failed_here!())?;
    let keys = statement.query_map([version], |row| row.get(0)).map_err(failed_here!())?;
    keys.collect::<rusqlite::Result<_>>().map_err(failed_here!())
}

pub struct CheckpointPage<E> {
    pub checkpoints: Vec<DiagnosticCheckpoint<E>>,
    pub next_cursor: Option<String>,
}

pub fn checkpoint_page<E: CheckpointEpisode + DeserializeOwned>(
    conn: &JournalRead<'_>,
    version: u32,
    cursor: Option<&str>,
    limit: u32,
) -> Result<CheckpointPage<E>> {
    if version == 0 || !(1..=128).contains(&limit) || cursor.is_some_and(|value| !valid_digest(value)) {
        return Err(locate_error!(problem(OutboxProblem::InvalidLimits)));
    }
    let mut checkpoints = Vec::new();
    let mut last = None;
    let mut more = false;
    visit_heads(
        conn,
        "WHERE controller_key>?1 AND controller_version=?2 ORDER BY controller_key LIMIT ?3",
        params![cursor.unwrap_or_default(), version, limit + 1],
        |head| {
            let checkpoint = head.checkpoint()?;
            if checkpoints.len() == limit as usize {
                more = true;
            } else {
                last = Some(head.scope.to_owned());
                checkpoints.push(checkpoint);
            }
            Ok(())
        },
    )?;
    Ok(CheckpointPage { checkpoints, next_cursor: if more { last } else { None } })
}
