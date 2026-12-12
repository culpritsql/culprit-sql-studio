//! The authoritative source remains the sealed capture. These ordered hints own independent pins.
use super::{registration::MAX_SYNTHESIS_RETAINED_HEADS, repository as capture_journal, *};
use culprit_protocol::DiagnosticCaptureRef;

pub(crate) struct ContextHead {
    pub capture: DiagnosticCaptureRef,
    pub source: String,
    pub from: String,
    pub until: String,
    pub family: String,
}

fn integrity() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
fn pin_owner(key: &str) -> String {
    format!("synthesis:context-head:{key}")
}
pub(crate) fn retain(tx: &CaptureTx<'_>, head: ContextHead, scope: &str, family_limit: u32) -> Result<()> {
    let ContextHead { capture, source, from, until, family } = head;
    let original = &capture;
    let revision = original.capture.revision.as_ref().ok_or_else(|| locate_error!(integrity()))?;
    let epoch = revision.owner_epoch.parse::<i64>().map_err(|_| locate_error!(integrity()))?;
    let sequence = revision.sequence.parse::<i64>().map_err(|_| locate_error!(integrity()))?;
    let key = original.key()?;
    tx.db()
        .execute(
            "INSERT OR IGNORE INTO synthesis_context_heads VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                key,
                scope,
                family,
                original.capture.observation_id,
                capture_journal::encode(original)?,
                source,
                from,
                until,
                epoch,
                sequence
            ],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    capture_journal::pin(tx, &pin_owner(&key), &original.capture.observation_id)?;
    trim(tx, Some((scope, &family)), family_limit)?;
    trim(tx, None, MAX_SYNTHESIS_RETAINED_HEADS)
}
fn trim(tx: &CaptureTx<'_>, selected: Option<(&str, &str)>, keep: u32) -> Result<()> {
    let removed: Vec<String> = match selected {
        Some((scope, family)) => {
            let mut query = tx.db().prepare("SELECT head_key FROM synthesis_context_heads WHERE scope_key=?1 AND family_key=?2 ORDER BY epoch DESC,sequence DESC LIMIT -1 OFFSET ?3").map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            query
                .query_map(params![scope, family, keep], |row| row.get(0))
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
                .collect::<rusqlite::Result<_>>()
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
        }
        None => {
            let mut query = tx
                .db()
                .prepare(
                    "SELECT head_key FROM synthesis_context_heads ORDER BY epoch DESC,sequence DESC LIMIT -1 OFFSET ?1",
                )
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            query
                .query_map([keep], |row| row.get(0))
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
                .collect::<rusqlite::Result<_>>()
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
        }
    };
    for key in removed {
        remove_key(tx, &key)?;
    }
    Ok(())
}
fn remove_key(tx: &CaptureTx<'_>, key: &str) -> Result<()> {
    capture_journal::unpin_owner(tx, &pin_owner(key))?;
    tx.db()
        .execute("DELETE FROM synthesis_context_heads WHERE head_key=?1", [key])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    Ok(())
}
pub(crate) fn remove(tx: &CaptureTx<'_>, id: &str) -> Result<()> {
    let keys: Vec<String> = {
        let mut query = tx
            .db()
            .prepare("SELECT head_key FROM synthesis_context_heads WHERE observation_id=?1 LIMIT ?2")
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        query
            .query_map(params![id, MAX_SYNTHESIS_RETAINED_HEADS], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
            .collect::<rusqlite::Result<_>>()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
    };
    for key in keys {
        remove_key(tx, &key)?;
    }
    Ok(())
}
pub(crate) fn select(conn: &JournalRead<'_>, scope: &str) -> Result<Vec<ContextHead>> {
    let mut query = conn.db().prepare("SELECT capture_json,source_json,collected_from,collected_until,family_key FROM synthesis_context_heads WHERE scope_key=?1 ORDER BY epoch DESC,sequence DESC LIMIT ?2").map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let rows = query
        .query_map(params![scope, MAX_SYNTHESIS_RETAINED_HEADS], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    rows.into_iter()
        .map(|(capture, source, from, until, family)| {
            Ok(ContextHead { capture: capture_journal::decode(&capture)?, source, from, until, family })
        })
        .collect()
}
