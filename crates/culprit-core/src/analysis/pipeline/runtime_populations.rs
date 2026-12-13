//! A positive observed group remains usable without becoming a complete replica inventory or an absence claim.
use crate::SnapshotDraft as Snapshot;
#[cfg(test)]
use culprit_model::coverage::{SourceOutcome, SourceState};

pub(super) fn qualify(snapshot: &mut Snapshot) {
    let catalog = snapshot
        .workload
        .as_ref()
        .and_then(|workload| workload.population_catalog.as_ref())
        .or(snapshot.runtime_populations.as_ref())
        .cloned();
    culprit_checks::pipeline::qualify_runtime_populations(catalog.as_ref(), &mut snapshot.sources);
}

#[cfg(test)]
mod tests;
