use super::*;

pub(crate) fn explain(snapshot: &mut Snapshot) -> Option<Box<culprit_core::TempdbMetadataMemoryReport>> {
    let read = culprit_core::facts::mssql::tempdb_metadata_memory(snapshot)?;
    let result = crate::tempdb_metadata_memory::explain_captured(read).map(Box::new);
    admit_explanation(
        snapshot,
        culprit_core::source_id::TEMPDB_METADATA_MEMORY.into(),
        culprit_core::message!("view.tempdb_metadata_memory.invalid"),
        result,
    )
}
