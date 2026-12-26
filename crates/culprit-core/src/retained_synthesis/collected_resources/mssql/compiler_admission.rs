//! Compiler admission readback preserves raw request and gateway receipts without a workload or pool ownership join.
use super::super::{
    CapturedState, DeliveryProblem, EvidenceCapture, Result, SnapshotDataset, SourceObservation, invalid,
};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::NativeDataset;
use culprit_model::locate_error;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::admission::CompilerAdmissionReport;

pub fn compiler_admission_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedResourceAnalysis<CompilerAdmissionReport>> {
    roster.require(&capture.source().target.engine())?;
    super::super::admit_selected(capture, roster)?;
    compiler_admission(capture)
}

pub fn compiler_admission(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<CompilerAdmissionReport>> {
    let dataset =
        capture.source().observation.snapshot().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?.dataset;
    if !matches!(
        dataset,
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CompilerAdmission)) | SnapshotDataset::Operational
    ) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let input =
        CapturedState::selected(capture, dataset, culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id)?;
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
    Ok(capture.with_report(report))
}
