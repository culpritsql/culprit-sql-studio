//! One selected status snapshot shares the ordinary activity projection and decoder.
use super::*;
use culprit_core::telemetry::{PostgresSlruCounters, PostgresSubtransactionCache};
use culprit_postgres_knowledge::transaction_metadata::{NativeBackendCache, decode_slrus, query};

#[cfg(test)]
use culprit_postgres_knowledge::transaction_metadata::slru_names;

pub(crate) fn classify(frame: &mut ActivityFrame) {
    for record in &mut frame.records {
        let Some(wait) = record.facts.as_mut().and_then(|actor| actor.wait.as_mut()) else { continue };
        wait.class = match wait.native_type.as_deref() {
            Some("LWLock: SubtransSLRU" | "LWLock: SubtransBuffer") => Some(ActivityWaitClass::SubtransactionMetadata),
            Some(
                "LWLock: MultiXactMemberSLRU"
                | "LWLock: MultiXactMemberBuffer"
                | "LWLock: MultiXactOffsetSLRU"
                | "LWLock: MultiXactOffsetBuffer"
                | "LWLock: MultiXactGen"
                | "LWLock: MultiXactTruncation",
            ) => Some(ActivityWaitClass::MultiTransactionMetadata),
            _ => wait.class,
        };
    }
}
pub(crate) struct Reading {
    pub frame: ActivityFrame,
    pub caches: Vec<PostgresSubtransactionCache>,
    pub slrus: Vec<PostgresSlruCounters>,
    pub native_rows: u32,
    pub limited: bool,
}
pub(crate) async fn read<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    focus_pid: u32,
    limit: usize,
) -> Result<Reading> {
    if !(1..=MAX_TRANSACTION_METADATA_BACKENDS).contains(&limit) {
        return Err(invalid());
    }
    let rows = reader.query(&query(meta.version, focus_pid, limit + 1)?, limit + 1).await?;
    if rows.is_empty() || rows.len() > limit + 1 {
        return Err(invalid());
    }
    let at = canonical_time(&text(&rows[0], "observed_at")?)?;
    let raw_slrus = text(&rows[0], "native_slrus")?;
    let slrus = decode_slrus(&raw_slrus, meta.version)?;
    let native_rows = rows.iter().filter(|row| row.text("pid").is_some()).count() as u32;
    let limited = native_rows as usize > limit;
    if ObservationBounds::new(&meta.at, &at).is_none() {
        return Err(CollectionStop::SourceChanged.error());
    }
    let mut caches = vec![];
    let mut records = vec![];
    let mut backends = BTreeSet::new();
    let mut sessions = BTreeSet::new();
    for row in rows {
        if row.text("observed_at").as_deref().and_then(|at| canonical_time(at).ok()) != Some(at.clone())
            || text(&row, "native_slrus")? != raw_slrus
        {
            return Err(invalid());
        }
        if row.text("pid").is_none() {
            continue;
        }
        let record = decode_row(row, &meta.database_oid)?;
        let actor = record.facts.clone().ok_or_else(invalid)?;
        if actor.database.as_deref() != Some(meta.database.database.as_str())
            || record.native_text("database_oid").as_deref() != Some(meta.database_oid.as_str())
        {
            return Err(invalid());
        }
        let native_cache = NativeBackendCache::decode(&record.row)?;
        let cache = PostgresSubtransactionCache {
            backend_id: native_cache.backend_id,
            transaction_started_at: record.native_text("transaction_start"),
            cached_subxids: native_cache.cached_subxids,
            overflowed: native_cache.overflowed,
            actor,
        };
        if !cache.is_valid()
            || !backends.insert(cache.backend_id)
            || !sessions.insert(cache.actor.key.session.clone())
            || (cache.actor.key.session.id != focus_pid.to_string() && cache.overflowed != Some(true))
        {
            return Err(invalid());
        }
        if records.len() < limit {
            caches.push(cache);
            records.push(record);
        }
    }
    let mut frame = ActivityFrame { at, records, locks: vec![] };
    classify(&mut frame);
    synchronize(&frame, &mut caches)?;
    Ok(Reading { frame, caches, slrus, native_rows, limited })
}
pub(crate) fn synchronize(frame: &ActivityFrame, caches: &mut [PostgresSubtransactionCache]) -> Result<()> {
    if frame.records.len() != caches.len() {
        return Err(invalid());
    }
    for (record, cache) in frame.records.iter().zip(caches) {
        let actor = record.facts.as_ref().ok_or_else(invalid)?;
        if actor.key != cache.actor.key {
            return Err(invalid());
        }
        cache.actor = actor.clone();
    }
    Ok(())
}
#[cfg(test)]
pub(crate) mod tests;
