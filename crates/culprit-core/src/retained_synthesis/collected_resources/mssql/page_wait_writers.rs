//! Writer access plans remain original captured facts, separate from latch ownership or page-level causation.
use super::super::{
    CapturedState, DeliveryProblem, EvidenceCapture, Result, SnapshotDataset, SourceObservation, invalid,
};
use crate::collected_resource_analysis::CollectedPageWaitWriterAnalysis;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::NativeDataset;
use culprit_model::locate_error;
use culprit_mssql_portable::capture::MssqlDataset;

pub fn page_wait_writers(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedPageWaitWriterAnalysis> {
    let input =
        CapturedState::new(capture, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitWriters)))?;
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitWritersScope { focus, .. })),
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
                crate::facts::MssqlFact::PageWaitWriters(observation),
            )) = &row.body
            else {
                return Err(locate_error!(invalid()));
            };
            if !focus.accepts_observation(&context, observation) {
                return Err(locate_error!(invalid()));
            }
            Ok(observation.as_ref())
        })
        .transpose()?;
    let source = input.outcome()?;
    let owner = roster.require(&context.target.engine())?;
    let report = culprit_mssql::request_work::page_waits::report::writers::explain_writers(
        focus,
        &context,
        observation,
        Some(&source),
        owner,
    )?;
    Ok(CollectedPageWaitWriterAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report,
    })
}
