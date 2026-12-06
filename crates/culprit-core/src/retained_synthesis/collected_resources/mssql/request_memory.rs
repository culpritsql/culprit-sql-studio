//! Request-memory investigation consumes only one authenticated database observation and its native generations.
use super::super::{
    CapturedState, EvidenceCapture, ObservationBody, Result, Roster, SnapshotDataset, invalid,
    request_memory_acquisition_context,
};
use crate::collected_resource_analysis::CollectedMemoryParticipantsAnalysis;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::MssqlDataset;
use culprit_model::locate_error;

pub fn request_memory_in(
    capture: &EvidenceCapture,
    roster: &crate::Roster,
) -> Result<CollectedMemoryParticipantsAnalysis> {
    request_memory_with(capture, roster)
}

fn request_memory_with(
    capture: &EvidenceCapture,
    roster: &crate::Roster,
) -> Result<CollectedMemoryParticipantsAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Mssql(MssqlDataset::CurrentRequestMemory))?;
    input.database()?;
    let context = crate::telemetry::request_memory_acquisition_context(capture.source())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let observations = input
        .rows()?
        .into_iter()
        .map(|row| {
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::ExecutionGrant(grant),
            )) = &row.body
            else {
                return Err(locate_error!(invalid()));
            };
            Ok(grant.as_ref())
        })
        .collect::<Result<Vec<_>>>()?;
    let source = input.outcome(observations.len())?;
    let evidence = culprit_core::analysis::request_memory::RequestMemoryEvidence {
        context: &context,
        observations: &observations,
    };
    let engine = crate::EngineAccess::admitted(roster.require(&capture.source().target.engine())?);
    let report = culprit_core::analysis::request_memory::explain_in(evidence, Some(&source), engine)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedMemoryParticipantsAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report,
    })
}
