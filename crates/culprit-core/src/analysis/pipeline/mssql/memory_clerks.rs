use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;

pub(crate) fn explain(
    snapshot: &mut Snapshot,
) -> Option<Box<culprit_mssql::resources::memory_clerks::report::MemoryClerkReport>> {
    match crate::analysis::memory_clerks::explain_snapshot(snapshot) {
        Ok(report) => report.map(Box::new),
        Err(error) => admit_explanation(
            snapshot,
            crate::source_id::MEMORY_CLERKS.into(),
            culprit_model::message!("collected.memory_clerks.invalid"),
            Err(error),
        ),
    }
}
