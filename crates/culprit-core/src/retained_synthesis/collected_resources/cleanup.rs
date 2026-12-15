//! Cleanup explanations use one authenticated capture and the same pure view as native scans.
mod mssql;

use super::{
    CapturedState, DeliveryProblem, EvidenceCapture, EvidenceFamily, Result, SnapshotCaptureHeader, SnapshotDataset,
    SourceObservation, invalid,
};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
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
    let owner = crate::engines::native_spec_for_id(&source.target.engine());
    let mut rows = groups.iter().flat_map(|group| group.rows().iter().copied());
    owner.verify_retained_cleanup_capture(source, native, &mut rows)?;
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
        if owner.explains_retained_cleanup_source(source, native, &group.coverage.source) {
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

#[cfg(test)]
mod tests {
    use crate::telemetry::{CollectionDescription, SourceObservation, StateSnapshotDescription};
    use culprit_model::{DatabaseIdentity, StateSourceCoverage, time::SourceContinuity};
    use culprit_portable_roster::engine_ids;
    use culprit_protocol::{CollectionTarget, DatasetFields, SourcePartition};

    #[test]
    fn non_mssql_engines_never_claim_mssql_cleanup_families() {
        for engine in
            [engine_ids::POSTGRES, engine_ids::MYSQL, engine_ids::YUGABYTE, engine_ids::CLICKHOUSE, engine_ids::SQLITE]
        {
            let native = StateSnapshotDescription {
                dataset: DatasetFields::Operational,
                observed_from: "2026-10-23T21:00:00Z".into(),
                observed_until: "2026-10-23T21:00:01Z".into(),
                records: 0,
                sources: vec![StateSourceCoverage::collected(crate::source_id::OPEN_TRANSACTIONS.into(), 0)],
            };
            let source = CollectionDescription {
                target: CollectionTarget::Database(DatabaseIdentity::server(
                    engine.clone(),
                    "app",
                    "db.example",
                    5432,
                    None,
                )),
                partition: SourcePartition::Target,
                source: crate::source_id::OPEN_TRANSACTIONS.into(),
                continuity: SourceContinuity::Unverified,
                observation: SourceObservation::Snapshot { snapshot: native.clone(), header: None, scope: None },
            };
            let spec = crate::engines::native_spec_for_id(&engine);
            for mssql_cleanup_source in [
                crate::source_id::OPEN_TRANSACTIONS,
                crate::source_id::VERSION_STORE,
                crate::source_id::PERSISTENT_VERSION_STORE,
            ] {
                assert!(
                    !spec.explains_retained_cleanup_source(&source, &native, mssql_cleanup_source),
                    "{engine:?} must never claim MSSQL cleanup family source {mssql_cleanup_source}"
                );
            }
            let mut empty = std::iter::empty();
            assert!(
                spec.verify_retained_cleanup_capture(&source, &native, &mut empty).is_err(),
                "{engine:?} operational capture must not validate through MSSQL cleanup rules"
            );
        }

        let mssql_native = StateSnapshotDescription {
            dataset: DatasetFields::Operational,
            observed_from: "2026-10-23T21:00:00Z".into(),
            observed_until: "2026-10-23T21:00:01Z".into(),
            records: 0,
            sources: vec![],
        };
        let mssql_source = CollectionDescription {
            target: CollectionTarget::Database(DatabaseIdentity::server(
                engine_ids::MSSQL,
                "app",
                "sql.example",
                1433,
                None,
            )),
            partition: SourcePartition::Target,
            source: crate::source_id::OPEN_TRANSACTIONS.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::Snapshot { snapshot: mssql_native.clone(), header: None, scope: None },
        };
        let mssql_spec = crate::engines::native_spec_for_id(&engine_ids::MSSQL);
        assert!(mssql_spec.explains_retained_cleanup_source(
            &mssql_source,
            &mssql_native,
            crate::source_id::OPEN_TRANSACTIONS
        ));
    }
}
