//! Request-memory investigation consumes only one authenticated database observation and its native generations.
use super::super::*;
use crate::remap_integrity;
use culprit_core::collected_resource_analysis::CollectedMemoryParticipantsAnalysis;
use culprit_core::locate_error;
use culprit_core::telemetry::MssqlDataset;

pub fn request_memory(capture: &EvidenceCapture) -> Result<CollectedMemoryParticipantsAnalysis> {
    request_memory_with(capture, None)
}

pub fn request_memory_in(
    capture: &EvidenceCapture,
    roster: &culprit_core::Roster,
) -> Result<CollectedMemoryParticipantsAnalysis> {
    request_memory_with(capture, Some(roster))
}

fn request_memory_with(
    capture: &EvidenceCapture,
    roster: Option<&culprit_core::Roster>,
) -> Result<CollectedMemoryParticipantsAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Mssql(MssqlDataset::CurrentRequestMemory))?;
    input.database()?;
    let context = RequestMemorySnapshot::acquisition_context(capture.source())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let observations = input
        .rows()?
        .into_iter()
        .map(|row| {
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::ExecutionGrant(grant),
            )) = &row.body
            else {
                return Err(locate_error!(invalid()));
            };
            Ok(grant.as_ref())
        })
        .collect::<Result<Vec<_>>>()?;
    let source = input.outcome(observations.len())?;
    let evidence =
        culprit_checks::request_memory::RequestMemoryEvidence { context: &context, observations: &observations };
    let report = match super::super::capture_access(capture, roster)? {
        Some(engine) => culprit_checks::request_memory::explain_in(evidence, Some(&source), engine),
        None => culprit_checks::request_memory::explain(evidence, Some(&source)),
    }
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedMemoryParticipantsAnalysis { context: crate::collected_context::from_capture(capture), report })
}
