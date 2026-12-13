//! Native reported holders retain point relationships, independent of writer plans or contention contribution.
use super::super::{
    CapturedState, DeliveryProblem, EvidenceCapture, Result, SnapshotDataset, SourceObservation, invalid,
};
use crate::collected_resource_analysis::CollectedPageTaskHolderAnalysis;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::NativeDataset;
use culprit_model::locate_error;
use culprit_mssql_portable::capture::MssqlDataset;

pub fn page_task_holders(capture: &EvidenceCapture) -> Result<CollectedPageTaskHolderAnalysis> {
    let input =
        CapturedState::new(capture, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageTaskHolders)))?;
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
    let source = input.outcome()?;
    let report = culprit_mssql::request_work::page_waits::report::holders::explain_task_holders(
        focus,
        &context,
        observation,
        Some(&source),
    )?;
    Ok(CollectedPageTaskHolderAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report,
    })
}
