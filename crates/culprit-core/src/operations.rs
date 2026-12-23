//! Read-only operational evidence. Each counter keeps its own scope/reset, and a comparison is made only between
//! matching sources in scans of the same database. Missing measurements never become zero.
use crate::SnapshotDraft as Snapshot;
use culprit_model::measurement::CounterReading;

/// Whether retained scan history can supply a baseline for any recorded counter.
pub fn has_baseline_inputs(snapshot: &Snapshot) -> bool {
    snapshot.indexes.iter().any(|index| index.contention().is_some())
        || snapshot.counters().next().is_some()
        || snapshot
            .observations
            .iter()
            .any(|row| row.body.engine_fact().and_then(crate::facts::EngineFact::as_file_health).is_some())
}

pub fn compare(previous: &Snapshot, current: &mut Snapshot) {
    let owner = current.server.engine.clone();
    compare_for_owner(previous, current, owner.clone());
}

pub fn compare_in(previous: &Snapshot, current: &mut Snapshot, engine: culprit_model::Engine) {
    compare_for_owner(previous, current, engine.id());
}

fn compare_for_owner(previous: &Snapshot, current: &mut Snapshot, id: culprit_model::EngineId) {
    if !previous.same_database(current)
        || culprit_model::format::epoch_seconds(&previous.taken_at)
            .zip(culprit_model::format::epoch_seconds(&current.taken_at))
            .is_none_or(|(a, b)| a >= b)
    {
        return;
    }
    let reference = culprit_model::identity::ScanReference::from(previous);
    for counter in current.counters_mut() {
        counter.before = previous
            .counters()
            .find(|p| {
                p.kind == counter.kind
                    && p.subject == counter.subject
                    && p.scope == counter.scope
                    && p.since.is_some()
                    && p.since == counter.since
                    && counter.count >= p.count
            })
            .map(|p| CounterReading {
                at: previous.taken_at.clone(),
                count: p.count,
                reference: Some(reference.clone()),
            });
    }
    crate::engines::native_spec_for_id(&id).history().compare_observations(previous, current);
}

#[cfg(test)]
mod sqlite_baseline_tests;
