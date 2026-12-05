//! Native reported holders retain point relationships, independent of writer plans or contention contribution.
use super::super::*;
use crate::remap_integrity;
use culprit_core::collected_resource_analysis::CollectedPageTaskHolderAnalysis;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::telemetry::MssqlDataset;
use culprit_model::locate_error;

pub fn page_task_holders(capture: &EvidenceCapture) -> Result<CollectedPageTaskHolderAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Mssql(MssqlDataset::PageTaskHolders))?;
    let SourceObservation::Snapshot {
        header: None,
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::PageTaskHoldersScope {
                focus, ..
            })),
        ..
    } = &capture.source().observation
    else {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    };
    if !capture.source().partition_is_consistent() || !capture.source().observation.covers_request() {
        return Err(locate_error!(invalid()));
    }
    let row = input.single_row()?;
    let context = NativeReadContext::from_snapshot(capture.source())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let observation = row
        .map(|row| {
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::PageTaskHolders(point),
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
    let report = culprit_checks::page_waits::explain_task_holders(focus, &context, observation, Some(&source))?;
    Ok(CollectedPageTaskHolderAnalysis { context: crate::collected_context::from_capture(capture), report })
}
