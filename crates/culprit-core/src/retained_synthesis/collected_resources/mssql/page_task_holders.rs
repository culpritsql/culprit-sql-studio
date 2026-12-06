//! Native reported holders retain point relationships, independent of writer plans or contention contribution.
use super::super::{
    CapturedState, DeliveryProblem, EvidenceCapture, ObservationBody, Result, SnapshotDataset, SourceObservation,
    invalid,
};
use crate::collected_resource_analysis::CollectedPageTaskHolderAnalysis;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::MssqlDataset;
use culprit_model::locate_error;

pub fn page_task_holders(capture: &EvidenceCapture) -> Result<CollectedPageTaskHolderAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Mssql(MssqlDataset::PageTaskHolders))?;
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageTaskHoldersScope { focus, .. })),
        ..
    } = &capture.source().observation
    else {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    };
    if !capture.source().partition_is_consistent() || !capture.source().observation.covers_request() {
        return Err(locate_error!(invalid()));
    }
    let row = input.single_row()?;
    let context = capture
        .source()
        .snapshot_read_context()
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let observation = row
        .map(|row| {
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::PageTaskHolders(point),
            )) = &row.body
            else {
                return Err(locate_error!(invalid()));
            };
            if !focus.accepts_observation(&context, point) {
                return Err(locate_error!(invalid()));
            }
            Ok(point.as_ref())
        })
        .transpose()?;
    let source = input.outcome(usize::from(row.is_some()))?;
    let report = culprit_core::analysis::page_waits::explain_task_holders(focus, &context, observation, Some(&source))?;
    Ok(CollectedPageTaskHolderAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report,
    })
}
