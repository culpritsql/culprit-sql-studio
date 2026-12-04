//! Writer access plans remain original captured facts, separate from latch ownership or page-level causation.
use super::super::*;
use crate::remap_integrity;
use culprit_core::collected_resource_analysis::CollectedPageWaitWriterAnalysis;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::telemetry::MssqlDataset;
use culprit_model::locate_error;

pub fn page_wait_writers(
    capture: &EvidenceCapture,
    roster: &culprit_core::Roster,
) -> Result<CollectedPageWaitWriterAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Mssql(MssqlDataset::PageWaitWriters))?;
    let SourceObservation::Snapshot {
        header: None,
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::PageWaitWritersScope {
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
                culprit_core::facts::MssqlFact::PageWaitWriters(observation),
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
    let source = input.outcome(usize::from(row.is_some()))?;
    let owner = roster.require(&context.target.engine())?;
    let report = culprit_checks::page_waits::explain_writers(focus, &context, observation, Some(&source), owner)?;
    Ok(CollectedPageWaitWriterAnalysis { context: crate::collected_context::from_capture(capture), report })
}
