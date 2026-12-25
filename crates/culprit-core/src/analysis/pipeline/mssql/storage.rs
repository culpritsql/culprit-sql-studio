use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;
pub(crate) fn explain(snapshot: &mut Snapshot) -> Option<Box<culprit_mssql::resources::space::report::StorageReport>> {
    let result = crate::analysis::storage::allocations(snapshot)
        .and_then(|_| crate::analysis::storage::explain_snapshot(snapshot));
    let source = crate::source_id::FILE_CAPACITY.into();
    admit_explanation(snapshot, source, culprit_model::message!("view.storage.invalid"), result).flatten().map(Box::new)
}
