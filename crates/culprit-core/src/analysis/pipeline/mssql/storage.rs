use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;
pub(crate) fn explain(snapshot: &mut Snapshot) -> Option<Box<culprit_mssql::resources::space::report::StorageReport>> {
    let result = crate::analysis::storage::AllocationEvidence::from_snapshot(snapshot)
        .and_then(|_| crate::analysis::storage::explain_snapshot(snapshot));
    match result {
        Ok(report) => report.map(Box::new),
        Err(error) => admit_explanation(
            snapshot,
            crate::source_id::FILE_CAPACITY.into(),
            culprit_model::message!("view.storage.invalid"),
            Err(error),
        ),
    }
}
