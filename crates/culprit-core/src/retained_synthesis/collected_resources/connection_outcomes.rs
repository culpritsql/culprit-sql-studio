//! Archived native counters use the scan's pure explanation; analysis never opens a source or recovery object.
use super::{CapturedState, DeliveryProblem, EvidenceCapture, Result, SnapshotDataset};
use crate::retained_synthesis::remap_integrity;
use crate::{ConnectionOutcomeSnapshot, collected_resource_analysis::CollectedResourceAnalysis};
use culprit_model::locate_error;
use culprit_protocol::reports::connection_outcome_report::ConnectionOutcomeReport;

pub fn connection_outcomes(
    capture: &EvidenceCapture,
) -> Result<CollectedResourceAnalysis<Box<ConnectionOutcomeReport>>> {
    let inputs = CapturedState::sources(capture, SnapshotDataset::Operational)?;
    let mut rows = Vec::new();
    for input in inputs {
        for row in input.into_rows() {
            if !matches!(row.body, crate::ObservationBody::CounterSet(_)) {
                return Err(DeliveryProblem::UnsupportedSchema.error());
            }
            rows.push(row.clone());
        }
    }
    let native = ConnectionOutcomeSnapshot::from_source(capture.source(), rows)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let report = culprit_core::analysis::connection_outcomes::explain(&native, capture.is_read_complete())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(capture.with_report(Box::new(report)))
}
