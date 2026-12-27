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
    events::EventAction,
    identity::{BaselineReference, ScanReference},
    period::epoch,
};

#[cfg(test)]
mod tests;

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
    let Some(EventHistory { events, mut inputs, unread_until }) =
        history.index_events(snapshot, now - HISTORY_SECONDS, now)?
    else {
        // Without the timeline every index may have come since the scan before.
        snapshot.indexes.iter_mut().for_each(|index| index.base.created_at_latest = Some(snapshot.taken_at.clone()));
        return Ok(Vec::new());
    };
    let gaps = look_into_gaps(history, snapshot, events.iter().chain(current), engine, &mut inputs);
    let unlisted_until = ages::later(gaps.unlisted_until, unread_until.as_deref());
    let known: Vec<_> = events.iter().chain(current).chain(&gaps.changes).map(index_event).collect();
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
            unlisted_until.as_deref(),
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

/// What happened to the indexes while scans couldn't list them.
#[derive(Default)]
struct Gaps {
    /// The creations and counter resets that the last full list before a gap shows, dated as late as they may be.
    changes: Vec<ChangeEvent>,
    /// The scan after the newest gap that has no full list before it, or none within the reads that are allowed.
    unlisted_until: Option<String>,
}

/// A comparison that lacked an index list tells no changes, so compare with the last full list before it. The newest
/// gap comes first: it's the one that decides how new an index may be when the reads run out.
fn look_into_gaps<'a>(
    history: &impl ScanHistory,
    snapshot: &Snapshot,
    events: impl Iterator<Item = &'a ChangeEvent>,
    engine: Engine,
    inputs: &mut Vec<ScanReference>,
) -> Gaps {
    let mut ends: Vec<_> = events
        .filter(|event| index_event(event).is_index_gap())
        .filter_map(|gap| Some((epoch(&gap.at)?, gap.at.as_str())))
        .collect();
    ends.sort_by(|a, b| b.0.total_cmp(&a.0));
    let mut found = Gaps::default();
    let (mut scans, mut reads) = (history.scans().iter().rev(), 0..MAX_BACKFILL);
    let mut listed_at = f64::INFINITY;
    for (end, at) in ends {
        // Gaps in a row have the same last full list, and the newest of them has told what it shows.
        if listed_at < end {
            continue;
        }
        let list = scans.by_ref().filter(|scan| scan.at < end).zip(reads.by_ref()).find_map(|(scan, _)| {
            let earlier = history.snapshot(&scan.id)?;
            (earlier.same_database(snapshot) && read_every_index(&earlier.sources)).then_some((scan.at, earlier))
        });
        let Some((scan_at, earlier)) = list else {
            // An older gap has no list either, and tells nothing newer.
            found.unlisted_until = Some(at.to_owned());
            break;
        };
        listed_at = scan_at;
        inputs.push(ScanReference::from(&earlier));
        let changes = diff_in(Some(&earlier), snapshot, Vec::new(), EngineAccess::admitted(engine));
        // A table that came is told without its indexes.
        let told =
            |event: &ChangeEvent| event.action == Some(EventAction::Created) || index_event(event).is_usage_reset();
        found.changes.extend(changes.into_iter().filter(told).map(|mut event| {
            event.redate(Some(&earlier.taken_at), at);
            event
        }));
    }
    found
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
