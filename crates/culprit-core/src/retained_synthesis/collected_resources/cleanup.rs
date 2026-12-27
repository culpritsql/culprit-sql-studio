//! Cleanup explanations use one authenticated capture and the same pure view as native scans.
mod mssql;

use super::{
    CapturedState, DeliveryProblem, EvidenceCapture, EvidenceFamily, Result, SnapshotCaptureHeader, SnapshotDataset,
    SourceObservation,
};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::engines::cleanup::CleanupEngine;
use crate::evidence::NativeProjection;
use crate::retained_synthesis::remap_integrity;
use culprit_model::{Roster, cleanup_report::CleanupReport, locate_error};

pub fn cleanup_in(capture: &EvidenceCapture, roster: &Roster) -> Result<CollectedResourceAnalysis<CleanupReport>> {
    cleanup_impl(capture, Some(roster))
}

pub fn cleanup(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<CleanupReport>> {
    cleanup_impl(capture, None)
}

fn cleanup_impl(
    capture: &EvidenceCapture,
    roster: Option<&Roster>,
) -> Result<CollectedResourceAnalysis<CleanupReport>> {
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
    let report = from_original_impl(&original, roster)?;
    Ok(capture.with_report(report))
}

pub fn from_original(original: &NativeProjection<'_>) -> Result<CleanupReport> {
    from_original_impl(original, None)
}

fn from_original_impl(original: &NativeProjection<'_>, roster: Option<&Roster>) -> Result<CleanupReport> {
    let source = original.source();
    let native = source.observation.snapshot().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    if !matches!(native.dataset, SnapshotDataset::Cleanup | SnapshotDataset::Operational)
        || source.target.database().is_none()
    {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let groups = CapturedState::from_original(original)?;
    let cleanup =
        CleanupEngine::of(&source.target.engine()).ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
    let rows = groups.iter().flat_map(|group| group.rows().iter().copied()).collect::<Vec<_>>();
    (cleanup.check_saved)(source, &rows)?;
    if let Some(roster) = roster {
        roster.require(&source.target.engine())?;
        culprit_evidence::original_projection::admit_records_in(
            source,
            original.records().iter().map(|row| row.row()),
            roster,
        )?;
    }

    let mut observations = Vec::new();
    let mut sources = Vec::new();
    for group in groups {
        let outcome = group.outcome()?;
        if (cleanup.reports)(&group.coverage.source) {
            sources.push(outcome);
            observations.extend(group.into_rows());
        }
    }
    if sources.is_empty() {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    culprit_core::analysis::cleanup::explain(&observations, &sources)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))
}

#[cfg(test)]
mod tests {
    use super::CleanupEngine;
    use crate::telemetry::{CollectionDescription, SourceObservation, StateSnapshotDescription};
    use culprit_model::{DatabaseIdentity, EngineId, StateSourceCoverage, time::SourceContinuity};
    use culprit_portable_roster::engine_ids;
    use culprit_protocol::{CollectionTarget, DatasetFields, SourcePartition};

    /// A read of all operational rows of one database that found nothing about cleanup.
    fn operational(engine: EngineId) -> CollectionDescription {
        let source = crate::source_id::OPEN_TRANSACTIONS;
        let snapshot = StateSnapshotDescription {
            dataset: DatasetFields::Operational,
            observed_from: "2026-10-23T21:00:00Z".into(),
            observed_until: "2026-10-23T21:00:01Z".into(),
            records: 0,
            sources: vec![StateSourceCoverage::collected(source.into(), 0)],
        };
        CollectionDescription {
            target: CollectionTarget::Database(DatabaseIdentity::server(engine, "app", "db.example", 1433, None)),
            partition: SourcePartition::Target,
            source: source.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::Snapshot { snapshot, header: None, scope: None },
        }
    }

    #[test]
    fn only_an_engine_that_explains_cleanup_can_answer_from_a_saved_capture() {
        for engine in [engine_ids::MYSQL, engine_ids::YUGABYTE, engine_ids::CLICKHOUSE, engine_ids::SQLITE] {
            assert!(CleanupEngine::of(&engine).is_none(), "{engine:?}");
        }
        let postgres = CleanupEngine::of(&engine_ids::POSTGRES).unwrap();
        assert!((postgres.check_saved)(&operational(engine_ids::POSTGRES), &[]).is_err(), "not a read of cleanup");
        let mssql = CleanupEngine::of(&engine_ids::MSSQL).unwrap();
        assert!((mssql.check_saved)(&operational(engine_ids::MSSQL), &[]).is_ok());
        assert!((mssql.reports)(crate::source_id::OPEN_TRANSACTIONS));
        assert!(!(mssql.reports)(culprit_mssql::read_sources::resources::VERSION_STORE.id));
    }
}
