//! Cleanup explanations use one authenticated capture and the same pure view as native scans.
mod mssql;

use super::{
    CapturedState, DeliveryProblem, EvidenceCapture, EvidenceFamily, Result, SnapshotCaptureHeader, SnapshotDataset,
    SourceObservation, invalid,
};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::evidence::NativeProjection;
use crate::retained_synthesis::remap_integrity;
use culprit_model::{cleanup_report::CleanupReport, locate_error};
use culprit_mssql::operations::reads::cleanup::CleanupFamily;
use culprit_postgres_knowledge::synthesis::cleanup::verify_retained_holders;
use culprit_protocol::SourcePartition;

pub fn cleanup(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<CleanupReport>> {
    if !matches!(
        capture.source().observation,
        SourceObservation::Snapshot {
            header: None | Some(SnapshotCaptureHeader::LocalResource { .. }),
            scope: None,
            ..
        }
    ) || !capture.families().contains(&EvidenceFamily::OperationalSamples)
    {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let original = capture.verified_original()?;
    let report = from_original(&original)?;
    Ok(capture.with_report(report))
}

pub fn from_original(original: &NativeProjection<'_>) -> Result<CleanupReport> {
    let source = original.source();
    let native = source.observation.snapshot().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    if !matches!(native.dataset, SnapshotDataset::Cleanup | SnapshotDataset::Operational)
        || source.target.database().is_none()
    {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let groups = CapturedState::from_original(original)?;
    let rows = groups.iter().flat_map(|group| group.rows().iter().copied());
    let holders = native.dataset == SnapshotDataset::Cleanup && source.partition == SourcePartition::Target;
    if holders {
        verify_retained_holders(
            &source.target,
            &source.partition,
            native,
            rows.map(crate::Observation::retention_row),
        )?;
    } else {
        source.retained_cleanup(rows)?;
    }

    let mut observations = Vec::new();
    let mut sources = Vec::new();
    for group in groups {
        let outcome = group.outcome()?;
        if holders || CleanupFamily::declared(&group.coverage.source).is_some_and(CleanupFamily::explains_cleanup) {
            sources.push(outcome);
            observations.extend(group.into_rows());
        }
    }
    if sources.is_empty() {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    culprit_core::analysis::cleanup::explain(
        culprit_core::analysis::cleanup::CleanupEvidence { retention: None, native: &observations },
        &sources,
    )
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))
}
