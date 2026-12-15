use super::{CapturedState, DeliveryProblem, EvidenceCapture, Result, SnapshotDataset, StorageRead};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::retained_synthesis::remap_integrity;
use culprit_model::{Roster, locate_error};
use culprit_mssql::resources::space::report::StorageReport;

pub fn storage(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<Box<StorageReport>>> {
    storage_impl(capture, None)
}

pub fn storage_in(capture: &EvidenceCapture, roster: &Roster) -> Result<CollectedResourceAnalysis<Box<StorageReport>>> {
    storage_impl(capture, Some(roster))
}

fn storage_impl(
    capture: &EvidenceCapture,
    roster: Option<&Roster>,
) -> Result<CollectedResourceAnalysis<Box<StorageReport>>> {
    let header = CapturedState::declared_snapshot(capture, SnapshotDataset::Operational)?;
    if !header.sources.iter().any(|entry| StorageRead::recognizes(&entry.source)) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let original = capture.verified_original()?;
    let points = CapturedState::verified_points(&original)?;
    let rows = points.into_iter().map(|(_, row)| row);
    let read = StorageRead::from_borrowed(capture.source(), rows, capture.is_read_complete())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    if let Some(roster) = roster {
        roster.require(&capture.source().target.engine())?;
        culprit_evidence::original_projection::admit_captures_in(std::iter::once(capture), roster)?;
    }
    let report = culprit_core::analysis::storage::explain(&read)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(capture.with_report(Box::new(report)))
}
