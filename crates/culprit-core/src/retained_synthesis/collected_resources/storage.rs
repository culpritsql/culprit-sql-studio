use super::{
    CapturedState, DeliveryProblem, EvidenceCapture, Result, SnapshotDataset, StorageRead, TelemetryRecord, invalid,
};
use crate::collected_resource_analysis::CollectedStorageAnalysis;
use crate::retained_synthesis::remap_integrity;
use culprit_model::locate_error;
pub fn storage(capture: &EvidenceCapture) -> Result<CollectedStorageAnalysis> {
    let inputs = CapturedState::sources(capture, SnapshotDataset::Operational)?;
    if !inputs.iter().any(|input| StorageRead::recognizes(&input.coverage.source)) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let rows = capture
        .records()
        .iter()
        .map(|record| {
            let TelemetryRecord::Operational(row) = &record.row().record else {
                return Err(locate_error!(invalid()));
            };
            Ok(row.clone())
        })
        .collect::<Result<Vec<_>>>()?;
    let read = StorageRead::from_source(capture.source(), rows, capture.is_read_complete())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedStorageAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report: Box::new(
            culprit_core::analysis::storage::explain(&read)
                .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?,
        ),
    })
}
