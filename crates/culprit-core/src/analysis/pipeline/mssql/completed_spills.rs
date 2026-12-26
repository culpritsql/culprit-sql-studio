//! Original cache-entry evidence is independent of the scan's aggregate workload population.
use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;

pub(crate) fn explain(
    snapshot: &mut Snapshot,
) -> Option<Box<culprit_mssql::plan_cache::runtime::spills_report::CompletedSpillReport>> {
    let result = crate::analysis::completed_spills::explain_snapshot(snapshot);
    let source = culprit_mssql::plan_capture::cache::CACHED_RUNTIME_READ_SOURCE.into();
    let message = culprit_model::message!("view.completed_spills.invalid");
    admit_explanation(snapshot, source, message, result).flatten().map(Box::new)
}

#[cfg(test)]
mod tests;
