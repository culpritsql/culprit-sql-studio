//! Cleanup explanations use one authenticated capture and the same pure view as native scans.
use culprit_core::evidence::EvidenceCapture;
use culprit_core::evidence::NativeProjection;
mod mssql;
mod postgres;
use super::*;
use crate::remap_integrity;
use culprit_core::{CleanupReport, collected_resource_analysis::CollectedCleanupAnalysis, locate_error, source_id};
use culprit_evidence::original_projection::OriginalProjection;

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
    Ok(CollectedCleanupAnalysis { context: crate::collected_context::from_capture(capture), report })
}

pub fn from_original(original: &dyn OriginalProjection<NativeProjection>) -> Result<CleanupReport> {
    let source = original.source();
    let native = source.observation.snapshot().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    if !matches!(native.dataset, SnapshotDataset::Cleanup | SnapshotDataset::Operational)
        || native.dataset.stream() != TelemetryStream::OperationalSamples
        || !original.selected_streams().any(|stream| stream == TelemetryStream::OperationalSamples)
    {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    if !source.target.is_valid() || !native.is_valid() {
        return Err(locate_error!(invalid()));
    }
    for record in original.records() {
        let TelemetryRecord::Operational(observation) = &record.row().record else {
            return Err(locate_error!(invalid()));
        };
        if !observation.is_valid() || !native.sources.iter().any(|coverage| coverage.source == observation.source) {
            return Err(locate_error!(invalid()));
        }
    }
    let local_cleanup =
        native.dataset == SnapshotDataset::Cleanup && matches!(source.partition, SourcePartition::InstanceLocal { .. });
    if local_cleanup {
        let context = NativeReadContext::from_snapshot(source)?;
        if context.target.engine() != culprit_core::engine_ids::MSSQL
            || !context.has_qualified_local_owner()
            || !matches!(context.partition, SourcePartition::InstanceLocal { member: Some(ref member), .. }
                if member.kind == SharedResourceKind::Instance)
        {
            return Err(locate_error!(invalid()));
        }
    }
    let database = source.target.database().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let bounds = ObservationBounds::new(&native.observed_from, &native.observed_until)
        .ok_or_else(|| locate_error!(invalid()))?;
    let mut observations = Vec::new();
    let mut sources = Vec::new();
    for coverage in &native.sources {
        let rows = original
            .records()
            .iter()
            .filter_map(|record| match &record.row().record {
                TelemetryRecord::Operational(observation) if observation.source == coverage.source => Some(observation),
                _ => None,
            })
            .collect::<Vec<_>>();
        let outcome = read_outcome(coverage, rows.len(), original.is_read_complete())?;
        match native.dataset {
            SnapshotDataset::Cleanup if local_cleanup => {
                if rows.len() > 1 {
                    return Err(locate_error!(invalid()));
                }
                let expected = mssql::accepts(&coverage.source, &rows);
                if !expected {
                    return Err(locate_error!(invalid()));
                }
                if coverage.source != source_id::VERSION_STORE {
                    sources.push(outcome);
                    observations.extend(rows);
                }
            }
            SnapshotDataset::Cleanup => {
                postgres::verify(&rows, &bounds, &database.database)?;
                sources.push(outcome);
                observations.extend(rows);
            }
            SnapshotDataset::Operational => {
                let selected =
                    rows.iter().copied().filter(|row| mssql::is_native_cleanup(&row.body)).collect::<Vec<_>>();
                let declared_cleanup = matches!(
                    coverage.source.as_str(),
                    source_id::PERSISTENT_VERSION_STORE | source_id::OPEN_TRANSACTIONS
                );
                if declared_cleanup || !selected.is_empty() {
                    if declared_cleanup && selected.len() != rows.len() {
                        return Err(locate_error!(invalid()));
                    }
                    sources.push(outcome);
                    observations.extend(selected);
                }
            }
            _ => unreachable!("dataset admitted before reading rows"),
        }
    }
    if sources.is_empty() {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    culprit_checks::cleanup::explain(
        culprit_checks::cleanup::CleanupEvidence { retention: None, native: &observations },
        &sources,
    )
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))
}
