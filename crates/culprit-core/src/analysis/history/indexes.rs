//! Supply portable index-age and replica rules with admitted observations.
use super::{Engine, EventHistory, ScanHistory, Snapshot, index_event};
use crate::{ChangeEvent, analysis::history_diff::diff_in};
use culprit_checks::{
    history::{HISTORY_SECONDS, ages, replica},
    views::comparison::read_every_index,
};
use culprit_model::{
    ResolvedServer,
    engine_access::EngineAccess,
    error::Result,
    events::{EventAction, EventKind},
    identity::{BaselineReference, ScanReference},
    period::epoch,
};

/// Bound cold reads while looking for an earlier observation of this database.
pub const MAX_BACKFILL: usize = 30;

pub fn date_new_indexes(
    history: &impl ScanHistory,
    snapshot: &mut Snapshot,
    current: &[ChangeEvent],
    engine: Engine,
) -> Result<Vec<BaselineReference>> {
    let server = ResolvedServer::open(&snapshot.server, engine)?;
    let Some(now) = epoch(&snapshot.taken_at) else { return Ok(Vec::new()) };
    let Some(EventHistory { events, mut inputs }) = history.index_events(snapshot, now - HISTORY_SECONDS, now)? else {
        return Ok(Vec::new());
    };
    let unseen = created_in_gaps(history, snapshot, events.iter().chain(current), engine, &mut inputs);
    let known: Vec<_> = events.iter().chain(current).chain(&unseen).map(index_event).collect();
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

/// A comparison that lacked an index list tells no creations. An index that the last full list before it doesn't have
/// may be as new as the scan after it.
fn created_in_gaps<'a>(
    history: &impl ScanHistory,
    snapshot: &Snapshot,
    events: impl Iterator<Item = &'a ChangeEvent>,
    engine: Engine,
    inputs: &mut Vec<ScanReference>,
) -> Vec<ChangeEvent> {
    let mut reads = MAX_BACKFILL;
    let mut created = Vec::new();
    for gap in events.filter(|event| index_event(event).is_index_gap()) {
        let Some(end) = epoch(&gap.at) else { continue };
        let earlier = history
            .scans()
            .iter()
            .rev()
            .filter(|scan| scan.at < end)
            .map_while(|scan| {
                reads = reads.checked_sub(1)?;
                Some(history.snapshot(&scan.id))
            })
            .flatten()
            .find(|scan| scan.same_database(snapshot) && read_every_index(&scan.sources));
        let Some(earlier) = earlier else { continue };
        inputs.push(ScanReference::from(&earlier));
        let changes = diff_in(Some(&earlier), snapshot, Vec::new(), EngineAccess::admitted(engine));
        created.extend(
            changes
                .into_iter()
                .filter(|event| event.kind == EventKind::Index && event.action == Some(EventAction::Created))
                .map(|mut event| {
                    event.redate(Some(&earlier.taken_at), &gap.at);
                    event
                }),
        );
    }
    created
}

/// Replica reads cannot establish index usage across the database. Some replica owners also
/// lack counters for writes that they replay.
pub fn set_aside_replica_usage(snapshot: &mut Snapshot, engine: Engine) {
    let Some(role) = snapshot.setting(culprit_model::catalog::REPLICA_SETTING).map(|s| s.value.clone()) else { return };
    replica::clear_usage_counters(
        &mut snapshot.server,
        &role,
        engine.replica_table_write_counters_unavailable(),
        snapshot.indexes.iter_mut().map(|i| &mut i.base),
        snapshot.tables.iter_mut().map(|t| &mut t.base),
    );
}
