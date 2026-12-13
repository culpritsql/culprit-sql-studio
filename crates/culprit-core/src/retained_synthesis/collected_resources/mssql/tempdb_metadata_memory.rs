//! Existing authenticated shared Operational rows enter the same pure tempdb metadata-memory interpretation once.
use super::super::{CapturedState, DeliveryProblem, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::retained_synthesis::remap_integrity;
use culprit_core::analysis::tempdb_metadata_memory::TempdbMetadataMemoryEvidence;
use culprit_model::locate_error;
use culprit_mssql::resources::tempdb_metadata_memory::report::TempdbMetadataMemoryReport;

pub fn tempdb_metadata_memory(
    capture: &EvidenceCapture,
) -> Result<CollectedResourceAnalysis<Box<TempdbMetadataMemoryReport>>> {
    let input = CapturedState::sources(capture, SnapshotDataset::Operational)?
        .into_iter()
        .find(|input| input.coverage.source == crate::source_id::TEMPDB_METADATA_MEMORY)
        .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let context = capture
        .source()
        .snapshot_read_context()
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let rows = input.rows();
    let report = culprit_core::analysis::tempdb_metadata_memory::explain(TempdbMetadataMemoryEvidence {
        context: &context,
        coverage: input.coverage,
        observations: rows,
        read_complete: capture.is_read_complete(),
    })
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(capture.with_report(Box::new(report)))
}
