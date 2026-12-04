//! One authenticated capture keeps original clerk coverage, server scope and independent warehouse body gaps.
use super::*;
use crate::remap_integrity;
use culprit_core::collected_resource_analysis::CollectedMemoryClerkAnalysis;
use culprit_core::evidence::EvidenceCapture;
use culprit_model::locate_error;

pub fn memory_clerks(capture: &EvidenceCapture) -> Result<CollectedMemoryClerkAnalysis> {
    let input = CapturedState::sources(capture, SnapshotDataset::Operational)?
        .into_iter()
        .find(|input| input.coverage.source == culprit_core::source_id::MEMORY_CLERKS)
        .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let rows = input.rows()?;
    let report = culprit_checks::memory_clerks::explain_source(
        capture.source(),
        input.coverage,
        &rows,
        capture.is_read_complete(),
    )
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedMemoryClerkAnalysis {
        context: crate::collected_context::from_capture(capture),
        report: Box::new(report),
    })
}
