//! Supply portable index-age and replica rules with admitted observations.
use super::{EventHistory, ResolvedEngine, ScanHistory, Snapshot, index_event};
use crate::ChangeEvent;
use culprit_checks::history::{HISTORY_SECONDS, ages, replica};
use culprit_model::period::epoch;
use culprit_model::{
    ResolvedServer,
    error::Result,
    identity::{BaselineReference, ScanReference},
};

/// Bound cold reads while looking for an earlier observation of this database.
pub const MAX_BACKFILL: usize = 30;

pub fn date_new_indexes(
    history: &impl ScanHistory,
    snapshot: &mut Snapshot,
    current: &[ChangeEvent],
    engine: ResolvedEngine,
) -> Result<Vec<BaselineReference>> {
    let server = ResolvedServer::open(&snapshot.server, engine)?;
    let Some(now) = epoch(&snapshot.taken_at) else { return Ok(Vec::new()) };
    let Some(EventHistory { events, mut inputs }) = history.index_events(snapshot, now - HISTORY_SECONDS, now)? else {
        return Ok(Vec::new());
    };
    let known: Vec<_> = events.iter().chain(current).map(index_event).collect();
    let first = history
        .scans()
        .iter()
        .filter(|scan| scan.at < now)
        .take(MAX_BACKFILL)
        .filter_map(|scan| history.snapshot(&scan.id))
        .find(|s| s.same_database(snapshot) && epoch(&s.taken_at).is_some_and(|t| t < now));
    let first_scan = first.as_ref().and_then(|s| epoch(&s.taken_at));
    if let Some(first) = first {
        inputs.push(ScanReference::from(&first));
    }

    let prior = history.scans().iter().rev().filter(|scan| scan.at < now).map(|scan| {
        let earlier = history.snapshot(&scan.id).filter(|s| s.same_database(snapshot))?;
        Some((ScanReference::from(&earlier), earlier.server))
    });
    let observed_since = ages::observed_counter_start(server, &snapshot.taken_at, prior, &mut inputs);
    for index in &mut snapshot.indexes {
        let index = &mut index.base;
        let dates = ages::index_dates(
            (&index.schema, &index.table),
            &index.name,
            &known,
            first_scan,
            index.counters_since.take(),
            observed_since.as_deref(),
        );
        index.created_at_latest = dates.created_at_latest;
        index.counters_since = dates.counters_since;
    }
    for table in &mut snapshot.tables {
        table.counters_since = ages::latest_usage_reset((&table.schema, &table.name), &known);
    }
    Ok(ages::unique_index_age_references(inputs))
}

/// Replica reads cannot establish index usage across the database. Some replica owners also
/// lack counters for writes that they replay.
pub fn set_aside_replica_usage(snapshot: &mut Snapshot, engine: ResolvedEngine) {
    let Some(role) = snapshot.setting(culprit_model::catalog::REPLICA_SETTING).map(|s| s.value.clone()) else { return };
    replica::clear_usage_counters(
        &mut snapshot.server,
        &role,
        engine.replica_table_write_counters_unavailable(),
        snapshot.indexes.iter_mut().map(|i| &mut i.base),
        snapshot.tables.iter_mut().map(|t| &mut t.base),
    );
}
