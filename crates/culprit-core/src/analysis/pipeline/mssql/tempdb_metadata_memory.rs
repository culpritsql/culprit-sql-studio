use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;

pub(crate) fn explain(
    snapshot: &mut Snapshot,
) -> Option<Box<culprit_mssql::resources::tempdb_metadata_memory::report::TempdbMetadataMemoryReport>> {
    let read = crate::facts::mssql::tempdb_metadata_memory(snapshot)?;
    let result = crate::analysis::tempdb_metadata_memory::explain_captured(read).map(Box::new);
    admit_explanation(
        snapshot,
        crate::source_id::TEMPDB_METADATA_MEMORY.into(),
        culprit_model::message!("view.tempdb_metadata_memory.invalid"),
        result,
    )
}
