//! One authenticated capture keeps original clerk coverage, server scope and independent warehouse body gaps.
use super::{CapturedState, DeliveryProblem, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::retained_synthesis::remap_integrity;
use culprit_model::locate_error;
use culprit_mssql::resources::memory_clerks::report::MemoryClerkReport;

pub fn memory_clerks(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<Box<MemoryClerkReport>>> {
    let input = CapturedState::sources(capture, SnapshotDataset::Operational)?
        .into_iter()
        .find(|input| input.coverage.source == crate::source_id::MEMORY_CLERKS)
        .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let rows = input.rows();
    let report = culprit_core::analysis::memory_clerks::explain_source(
        capture.source(),
        input.coverage,
        rows,
        capture.is_read_complete(),
    )
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(capture.with_report(Box::new(report)))
}
