//! Compiler admission readback preserves raw request and gateway receipts without a workload or pool ownership join.
use super::super::{
    CapturedState, CompilerAdmissionSnapshot, DeliveryProblem, EvidenceCapture, Result, SnapshotDataset,
    SourceObservation, invalid,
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
    let snapshot = CompilerAdmissionSnapshot {
        source: input.coverage.source.clone(),
        context: Some(
            capture
                .source()
                .snapshot_read_context()
                .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?,
        ),
        observations: input.into_rows().into_iter().cloned().collect(),
    };
    if let SourceObservation::Snapshot {
        header: None,
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedCompilationAdmissionScope {
                result, ..
            })),
        ..
    } = &capture.source().observation
        && (!result.focus.matches_capture_scope(capture.source())
            || snapshot.observations.iter().any(|row| !result.accepts_observation(row))
            || capture.is_read_complete() && !result.matches_observations(&snapshot.observations))
    {
        return Err(locate_error!(invalid()));
    }
    let report = culprit_core::analysis::compiler_admission::explain(&snapshot, Some(&source))
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedCompilerAdmissionAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report,
    })
}
