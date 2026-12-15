//! One authenticated capture keeps original clerk coverage, server scope and independent warehouse body gaps.
use super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::retained_synthesis::remap_integrity;
use culprit_model::{Roster, locate_error};
use culprit_mssql::resources::memory_clerks::report::MemoryClerkReport;

pub fn memory_clerks(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<Box<MemoryClerkReport>>> {
    memory_clerks_impl(capture, None)
}

pub fn memory_clerks_in(
    capture: &EvidenceCapture,
    roster: &Roster,
) -> Result<CollectedResourceAnalysis<Box<MemoryClerkReport>>> {
    memory_clerks_impl(capture, Some(roster))
}

fn memory_clerks_impl(
    capture: &EvidenceCapture,
    roster: Option<&Roster>,
) -> Result<CollectedResourceAnalysis<Box<MemoryClerkReport>>> {
    let input = CapturedState::selected(capture, SnapshotDataset::Operational, crate::source_id::MEMORY_CLERKS)?;
    if let Some(roster) = roster {
        roster.require(&capture.source().target.engine())?;
        culprit_evidence::original_projection::admit_captures_in(std::iter::once(capture), roster)?;
    }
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
