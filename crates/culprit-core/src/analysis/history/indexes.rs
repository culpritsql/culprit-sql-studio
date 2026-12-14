//! Supply portable index-age and replica rules with admitted observations.
use super::{EventHistory, ResolvedEngine, ScanHistory, Snapshot, index_event};
use crate::ChangeEvent;
use culprit_checks::history::{HISTORY_SECONDS, ages, replica};
use culprit_model::period::epoch;
use culprit_model::{
    Capability,
    error::Result,
    identity::{BaselinePurpose, BaselineReference, ScanReference},
};

/// Bound cold reads while looking for an earlier observation of this database.
pub const MAX_BACKFILL: usize = 30;

pub fn date_new_indexes(
    history: &impl ScanHistory,
    snapshot: &mut Snapshot,
    current: &[ChangeEvent],
    engine: ResolvedEngine,
) -> Result<Vec<BaselineReference>> {
    culprit_model::ResolvedServer::open(&snapshot.server, engine)?;
    let Some(now) = epoch(&snapshot.taken_at) else { return Ok(Vec::new()) };
    let EventHistory { events, mut inputs } = history.events(snapshot, now - HISTORY_SECONDS, now)?;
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

    let observed_since = uses_observed_counters(snapshot, engine).then(|| {
        counters_since(history, snapshot, now, &mut inputs, engine).unwrap_or_else(|| snapshot.taken_at.clone())
    });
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
    Ok(unique_references(inputs))
}

fn unique_references(inputs: Vec<ScanReference>) -> Vec<BaselineReference> {
    let mut references = Vec::new();
    for scan in inputs {
        let reference =
            BaselineReference { purpose: BaselinePurpose::IndexAge, scan, measurement: None, redaction_stamps: None };
        if !references.contains(&reference) {
            references.push(reference);
        }
    }
    references
}

/// When the source cannot date enabling or resetting its counters, only observed continuity counts.
fn uses_observed_counters(s: &Snapshot, engine: ResolvedEngine) -> bool {
    culprit_model::ResolvedServer::open(&s.server, engine)
        .ok()
        .and_then(|server| server.product_descriptor())
        .is_some_and(|product| product.has_userstat_index_counters)
        && s.server.has(Capability::IndexUsage)
        && !s.server.has(Capability::PerformanceSchema)
}

const USAGE_SCANS: usize = 10;

/// An observation that counted otherwise or stopped counting ends the continuous run.
fn counters_since(
    history: &impl ScanHistory,
    current: &Snapshot,
    now: f64,
    inputs: &mut Vec<ScanReference>,
    engine: ResolvedEngine,
) -> Option<String> {
    let mut since = None;
    for scan in history.scans().iter().rev().filter(|scan| scan.at < now).take(USAGE_SCANS) {
        let Some(s) = history.snapshot(&scan.id) else { continue };
        if !s.same_database(current) || epoch(&s.taken_at).is_none_or(|t| t >= now) {
            break;
        }
        inputs.push(ScanReference::from(&s));
        if !uses_observed_counters(&s, engine) {
            break;
        }
        since = Some(s.taken_at);
    }
    since
}

/// Replica reads cannot establish index usage across the database. Some replica owners also
/// lack counters for writes that they replay.
pub fn set_aside_replica_usage(snapshot: &mut Snapshot, engine: ResolvedEngine) {
    let Some(role) = snapshot.setting(culprit_model::catalog::REPLICA_SETTING).map(|s| s.value.clone()) else { return };
    replica::withhold_usage(&mut snapshot.server, &role);
    let standby = engine.replica_table_write_counters_unavailable();
    for i in &mut snapshot.indexes {
        (i.reads, i.writes, i.seeks, i.scans, i.lookups, i.last_read) = (None, None, None, None, None, None);
    }
    for t in &mut snapshot.tables {
        (t.seq_scans, t.seq_rows_read, t.index_scans) = (None, None, None);
        if standby {
            (t.inserts, t.updates, t.deletes, t.modifications_since_analyze) = (None, None, None, None);
        }
    }
}
