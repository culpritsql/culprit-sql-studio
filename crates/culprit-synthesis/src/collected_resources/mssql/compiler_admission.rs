//! Compiler admission readback preserves raw request and gateway receipts without a workload or pool ownership join.
use super::super::*;
use crate::remap_integrity;
use culprit_core::collected_resource_analysis::CollectedCompilerAdmissionAnalysis;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::telemetry::MssqlDataset;
use culprit_model::locate_error;

pub fn compiler_admission(capture: &EvidenceCapture) -> Result<CollectedCompilerAdmissionAnalysis> {
    let dataset =
        capture.source().observation.snapshot().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?.dataset;
    if !matches!(dataset, SnapshotDataset::Mssql(MssqlDataset::CompilerAdmission) | SnapshotDataset::Operational) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let sources = CapturedState::sources(capture, dataset)?;
    let input = sources
        .into_iter()
        .find(|source| source.coverage.source == culprit_core::source_id::COMPILATION_GATEWAYS)
        .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let rows = input.rows()?;
    let source = input.outcome(rows.len())?;
    let snapshot = CompilerAdmissionSnapshot {
        source: input.coverage.source.clone(),
        context: Some(
            NativeReadContext::from_snapshot(capture.source())
                .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?,
        ),
        observations: rows.into_iter().cloned().collect(),
    };
    if let SourceObservation::Snapshot {
        header: None,
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::FocusedCompilationAdmissionScope {
                result,
                ..
            })),
        ..
    } = &capture.source().observation
        && (!result.focus.matches_capture_scope(capture.source())
            || snapshot.observations.iter().any(|row| !result.accepts_observation(row))
            || capture.is_read_complete() && !result.matches_observations(&snapshot.observations))
    {
        return Err(locate_error!(invalid()));
    }
    let report = culprit_checks::compiler_admission::explain(&snapshot, Some(&source))
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedCompilerAdmissionAnalysis { context: crate::collected_context::from_capture(capture), report })
}
