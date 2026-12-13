//! Compiler admission readback preserves raw request and gateway receipts without a workload or pool ownership join.
use super::super::{
    CapturedState, DeliveryProblem, EvidenceCapture, Result, SnapshotDataset, SourceObservation, invalid,
};
use crate::collected_resource_analysis::CollectedCompilerAdmissionAnalysis;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::NativeDataset;
use culprit_model::locate_error;
use culprit_mssql_portable::capture::MssqlDataset;

pub fn compiler_admission(capture: &EvidenceCapture) -> Result<CollectedCompilerAdmissionAnalysis> {
    let dataset =
        capture.source().observation.snapshot().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?.dataset;
    if !matches!(
        dataset,
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CompilerAdmission)) | SnapshotDataset::Operational
    ) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let sources = CapturedState::sources(capture, dataset)?;
    let input = sources
        .into_iter()
        .find(|source| source.coverage.source == crate::source_id::COMPILATION_GATEWAYS)
        .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let source = input.outcome()?;
    let context = capture
        .source()
        .snapshot_read_context()
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let observations = input.rows().iter().copied();
    if let SourceObservation::Snapshot {
        header: None,
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedCompilationAdmissionScope {
                result, ..
            })),
        ..
    } = &capture.source().observation
        && (!result.focus.matches_capture_scope(capture.source())
            || observations.clone().any(|row| !result.accepts_observation(row))
            || capture.is_read_complete() && !result.matches_observations(observations.clone()))
    {
        return Err(locate_error!(invalid()));
    }
    let report = culprit_mssql::request_work::compiler::report::from_observations(
        &input.coverage.source,
        Some(&context),
        observations,
        Some(&source),
    )
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedCompilerAdmissionAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report,
    })
}
