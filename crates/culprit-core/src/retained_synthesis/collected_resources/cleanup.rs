//! Cleanup explanations use one authenticated capture and the same pure view as native scans.
mod mssql;

use super::{
    CapturedState, DeliveryProblem, EvidenceCapture, EvidenceFamily, Result, SnapshotCaptureHeader, SnapshotDataset,
    SourceObservation, invalid,
};
use crate::collected_resource_analysis::CollectedCleanupAnalysis;
use crate::evidence::NativeProjection;
use crate::facts::CleanupObservation;
use crate::retained_synthesis::remap_integrity;
use culprit_evidence::original_projection::OriginalProjection;
use culprit_model::{cleanup_report::CleanupReport, locate_error};
use culprit_mssql::operations::reads::cleanup::{CleanupFamily, RetainedCleanup, has_local_cleanup_owner};
use culprit_protocol::SourcePartition;

pub fn cleanup(capture: &EvidenceCapture) -> Result<CollectedCleanupAnalysis> {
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
    Ok(CollectedCleanupAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report,
    })
}

pub fn from_original(original: &dyn OriginalProjection<NativeProjection>) -> Result<CleanupReport> {
    let source = original.source();
    let native = source.observation.snapshot().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    if !matches!(native.dataset, SnapshotDataset::Cleanup | SnapshotDataset::Operational)
        || source.target.database().is_none()
    {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let local =
        native.dataset == SnapshotDataset::Cleanup && matches!(source.partition, SourcePartition::InstanceLocal { .. });
    if local && !has_local_cleanup_owner(&source.snapshot_read_context()?) {
        return Err(locate_error!(invalid()));
    }

    let mut cleanup = RetainedCleanup::default();
    let mut observations = Vec::new();
    let mut sources = Vec::new();
    for group in CapturedState::from_original(original)? {
        let outcome = group.outcome()?;
        if native.dataset == SnapshotDataset::Cleanup && !local {
            verify_retained_holders(&group)?;
        } else {
            for row in group.rows() {
                row.record_cleanup(&mut cleanup)?;
            }
            let family = CleanupFamily::declared(&group.coverage.source);
            if local && family.is_none() {
                return Err(locate_error!(invalid()));
            }
            if !family.is_some_and(CleanupFamily::explains_cleanup) {
                continue;
            }
        }
        sources.push(outcome);
        observations.extend(group.into_rows());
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

fn verify_retained_holders(group: &CapturedState<'_>) -> Result<()> {
    let bounds = group.bounds()?;
    let database = &group.database()?.database;
    for row in group.rows() {
        match row.body.cleanup_observation() {
            Some(CleanupObservation::Holder(holder)) => {
                culprit_postgres_knowledge::synthesis::cleanup::verify_retained_holder_bounds(
                    &bounds, holder, database,
                )?
            }
            Some(CleanupObservation::Coverage(_)) => (),
            _ => return Err(locate_error!(invalid())),
        }
    }
    Ok(())
}
