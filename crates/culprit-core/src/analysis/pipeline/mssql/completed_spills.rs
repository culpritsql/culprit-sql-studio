//! Original cache-entry evidence is independent of the scan's aggregate workload population.
use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;
use culprit_model::t;

pub(crate) fn explain(
    snapshot: &mut Snapshot,
) -> Option<Box<culprit_mssql::plan_cache::runtime::spills_report::CompletedSpillReport>> {
    crate::facts::mssql::cached_runtime(snapshot)?;
    let result = crate::analysis::completed_spills::explain_snapshot(snapshot).and_then(|report| {
        report.map(Box::new).ok_or_else(|| culprit_model::error::Error::invalid(t!("view.completed_spills.invalid")))
    });
    admit_explanation(
        snapshot,
        culprit_mssql::plan_capture::cache::CACHED_RUNTIME_READ_SOURCE.into(),
        culprit_model::message!("view.completed_spills.invalid"),
        result,
    )
}

#[cfg(test)]
mod tests;
