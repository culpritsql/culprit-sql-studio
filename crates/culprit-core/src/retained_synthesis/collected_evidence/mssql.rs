use super::{Result, invalid};
use crate::Pressure;
use crate::SnapshotDraft as Snapshot;
use crate::evidence::NativeProjection;
use crate::telemetry::{NativeDataset, SnapshotDataset, StateSnapshotDescription, StorageRead, TelemetryRecord};
use culprit_evidence::original_projection::coverage::RetainedCoverage;
use culprit_evidence::original_projection::finding::OperationalEvidence;
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::{finding::FindingCause, locate_error};
use culprit_mssql::backup_history::SOURCE as MSSQL_BACKUP_HISTORY_SOURCE;
use culprit_mssql::catalog::database_properties::DATABASE_PROPERTIES_SOURCE;
use culprit_mssql::catalog::database_properties::DatabasePropertiesRead;
use culprit_mssql::dataset::{DatabaseAnalysis, DatasetRules};
use culprit_mssql::plan_cache::summary::PlanCacheSummary;

fn populate_backup_history(
    original: &NativeProjection<'_>,
    snapshot: &mut Snapshot,
    measured: &mut OperationalEvidence,
) -> Result<()> {
    let points = CapturedRows::<crate::Observation>::verified_points(original)?;
    let report = crate::analysis::backup_history::explain_rows(
        original.source(),
        points.iter().map(|&(_, row)| row),
        original.is_read_complete(),
    )?;
    RetainedCoverage::record(&mut snapshot.sources, culprit_mssql::backup_history::source_outcome(&report)?);
    if let Some(age) = culprit_mssql::backup_history::last_full_backup(&report) {
        if let Some(key) = age.observation_key {
            let &(position, _) = points
                .iter()
                .find(|(_, row)| row.source == MSSQL_BACKUP_HISTORY_SOURCE && row.key == key)
                .ok_or_else(|| locate_error!(invalid()))?;
            measured.record(FindingCause::FullBackupAge, position);
        }
        snapshot.posture_or_insert_default()?.last_full_backup_days = Some(age.days);
        RetainedCoverage::record_posture(&mut snapshot.sources)?;
    }
    Ok(())
}

type Projection = fn(&NativeProjection<'_>, &mut Snapshot, &mut OperationalEvidence) -> Result<()>;

fn populate_plan_cache(
    original: &NativeProjection<'_>,
    snapshot: &mut Snapshot,
    measured: &mut OperationalEvidence,
) -> Result<()> {
    let points = CapturedRows::<crate::Observation>::verified_points(original)?;
    let header = original.source().observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    let samples =
        points.iter().map(|&(position, row)| PlanCacheSummary::recorded_counter(row).map(|sample| (position, sample)));
    let complete = original.is_read_complete();
    let summary = PlanCacheSummary::retained(&header.sources, samples, complete)?;
    let plan_cache = summary.map(|point| {
        for position in point.advice_positions {
            measured.record(FindingCause::PlanCache, position);
        }
        point.application
    });
    snapshot.native =
        Some(culprit_mssql::snapshot_facts::MssqlSnapshotFacts { plan_cache, ..Default::default() }.into());
    culprit_evidence::original_projection::state::record_sources(
        &mut snapshot.sources,
        &header.sources,
        points.into_iter().map(|(_, row)| row.source.as_str()),
        complete,
    )
}

fn populate_wait_counters(
    original: &NativeProjection<'_>,
    snapshot: &mut Snapshot,
    measured: &mut OperationalEvidence,
) -> Result<()> {
    let read = original
        .source()
        .retained_wait_counters(CapturedRows::from_original(original)?, original.is_read_complete())?;
    // The report uses native order. Finding links index the supplied capture.
    for (position, row) in original.records().iter().enumerate() {
        let TelemetryRecord::WaitCounter(obs) = &row.row().record else { return Err(locate_error!(invalid())) };
        if culprit_mssql::activity::waits::supports_synchronous_refresh(obs) {
            measured.record(FindingCause::SynchronousStatisticsRefresh, position);
        }
    }
    let checked = crate::telemetry::checked_wait_counters(&read, &snapshot.server.engine)
        .ok_or_else(|| locate_error!(invalid()))?;
    snapshot.waits = culprit_mssql::activity::waits::database_waits(&checked)?;
    for outcome in culprit_checks::views::wait_counters::source_outcomes(&checked)? {
        RetainedCoverage::record(&mut snapshot.sources, outcome);
    }
    snapshot.pressure.get_or_insert_with(Pressure::default).native.wait_counters = Some(Box::new(read));
    Ok(())
}

pub(crate) fn operational_projection(dataset: NativeDataset) -> Option<Projection> {
    Some(match dataset.mssql()?.database_analysis()? {
        DatabaseAnalysis::PlanCache => populate_plan_cache,
        DatabaseAnalysis::Waits => populate_wait_counters,
        DatabaseAnalysis::LastFullBackup => populate_backup_history,
    })
}

pub(crate) fn apply_operational_population(
    snapshot: &mut Snapshot,
    original: &NativeProjection<'_>,
    header: &StateSnapshotDescription,
    measured: &mut OperationalEvidence,
) -> Result<()> {
    let points = CapturedRows::<crate::Observation>::verified_points(original)?;
    // Source names are local to the admitted engine, including on an empty read.
    if snapshot.server.engine != culprit_mssql::ID {
        return Ok(());
    }
    let complete = original.is_read_complete();
    let rows = || points.iter().map(|&(_, row)| row);
    let cleanup = original.source().retained_cleanup(rows())?;
    if let Some(oldest) = cleanup.oldest() {
        snapshot.pressure.get_or_insert_with(Pressure::default).oldest_transaction = Some(oldest);
    }
    if header.dataset == SnapshotDataset::Cleanup {
        return culprit_evidence::original_projection::state::record_sources(
            &mut snapshot.sources,
            &header.sources,
            rows().map(|row| row.source.as_str()),
            complete,
        );
    }
    if header.dataset != SnapshotDataset::Operational {
        return Ok(());
    }
    if header.sources.iter().any(|entry| StorageRead::recognizes(&entry.source)) {
        let storage = StorageRead::from_borrowed(original.source(), rows(), complete)?;
        apply_retained_storage(snapshot, storage)?;
    }
    let Some(&(position, _)) = points.iter().find(|(_, row)| row.source == DATABASE_PROPERTIES_SOURCE) else {
        return Ok(());
    };
    let properties = DatabasePropertiesRead::from_rows(original.source(), rows(), complete)?;
    if let Some(days) = properties.retained_integrity_check_days() {
        measured.record(FindingCause::IntegrityCheckAge, position);
        snapshot.posture_or_insert_default()?.last_integrity_check_days = Some(days);
        RetainedCoverage::record_posture(&mut snapshot.sources)?;
    }
    Ok(())
}

fn apply_retained_storage(snapshot: &mut Snapshot, storage: StorageRead) -> Result<()> {
    for outcome in storage.source_outcomes()? {
        RetainedCoverage::record(&mut snapshot.sources, outcome);
    }
    snapshot.set_spaces(storage.projected_spaces().collect());
    crate::facts::mssql::set_storage_read(snapshot, Some(Box::new(storage)))
}
