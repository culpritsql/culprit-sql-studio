//! Request-memory investigation consumes only one authenticated database observation and its native generations.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedMemoryParticipantsAnalysis;
use crate::retained_synthesis::{operational_reports::execution_grants, remap_integrity};
use crate::telemetry::NativeDataset;
use culprit_model::locate_error;
use culprit_mssql_portable::capture::MssqlDataset;

pub fn request_memory_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedMemoryParticipantsAnalysis> {
    let input =
        CapturedState::new(capture, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory)))?;
    input.database()?;
    let context = crate::telemetry::request_memory_acquisition_context(capture.source())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let source = input.outcome()?;
    let observations = execution_grants(input.into_rows())?;
    let evidence = culprit_core::analysis::request_memory::RequestMemoryEvidence {
        context: &context,
        observations: &observations,
    };
    let engine =
        culprit_model::engine_access::EngineAccess::admitted(roster.require(&capture.source().target.engine())?);
    let report = culprit_core::analysis::request_memory::explain_in(evidence, Some(&source), engine)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedMemoryParticipantsAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report,
    })
}
