use super::{Pressure, Result, StorageRead, TelemetryRecord, invalid, source_id};
use crate::SnapshotDraft as Snapshot;
use crate::evidence::NativeProjection;
use crate::telemetry::{NativeDataset, SnapshotDataset, StateSnapshotDescription};
use culprit_evidence::original_projection::coverage::RetainedCoverage;
use culprit_evidence::original_projection::finding::OperationalEvidence;
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::{finding::FindingCause, locate_error};
use culprit_mssql::backup_history::SOURCE as MSSQL_BACKUP_HISTORY_SOURCE;
use culprit_mssql::catalog::database_properties::DATABASE_PROPERTIES_SOURCE;
use culprit_mssql::dataset::{DatabaseAnalysis, DatasetRules};
use culprit_mssql::operations::reads::cleanup::RetainedCleanup;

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
    let samples = points.iter().map(|&(position, row)| {
        let crate::ObservationBody::CounterSample(sample) = &row.body else { return None };
        (row.source == source_id::PLAN_CACHE_USE
            && row.key == sample.key
            && row.scope == sample.scope
            && row.identity.is_none()
            && row.window.is_none()
            && row.coverage.is_none())
        .then_some((position, sample))
    });
    let complete = original.is_read_complete();
    let summary = culprit_mssql::plan_cache::summary::PlanCacheSummary::retained(&header.sources, samples, complete)?;
    snapshot.plan_cache = summary.map(|point| {
        for position in point.advice_positions {
            measured.record(FindingCause::PlanCache, position);
        }
        point.application
    });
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

impl NativeDataset {
    pub(super) fn operational_projection(self) -> Option<Projection> {
        Some(match self.mssql()?.database_analysis()? {
            DatabaseAnalysis::PlanCache => populate_plan_cache,
            DatabaseAnalysis::Waits => populate_wait_counters,
            DatabaseAnalysis::LastFullBackup => populate_backup_history,
        })
    }
}

impl Snapshot {
    pub(super) fn apply_operational_population(
        &mut self,
        original: &NativeProjection<'_>,
        header: &StateSnapshotDescription,
        measured: &mut OperationalEvidence,
    ) -> Result<()> {
        let points = CapturedRows::<crate::Observation>::verified_points(original)?;
        let complete = original.is_read_complete();
        let rows = || points.iter().map(|&(_, row)| row);
        if self.server.engine == culprit_portable_roster::engine_ids::MSSQL {
            self.apply_retained_cleanup(rows())?;
            if header.dataset == SnapshotDataset::Cleanup {
                for coverage in &header.sources {
                    if culprit_mssql::operations::reads::cleanup::CleanupFamily::declared(&coverage.source).is_some() {
                        RetainedCoverage::record(
                            &mut self.sources,
                            coverage.state.recorded_outcome(coverage.source_id()?, complete),
                        );
                    }
                }
            }
        }
        if header.dataset != SnapshotDataset::Operational {
            return Ok(());
        }
        if header.sources.iter().any(|entry| StorageRead::recognizes(&entry.source)) {
            let storage = StorageRead::from_borrowed(original.source(), rows(), complete)?;
            self.apply_retained_storage(storage)?;
        }
        let Some(&(position, _)) = points.iter().find(|(_, row)| row.source == DATABASE_PROPERTIES_SOURCE) else {
            return Ok(());
        };
        let properties = crate::telemetry::database_properties_read(original.source(), rows(), complete)?;
        if let Some(days) = properties.retained_integrity_check_days() {
            measured.record(FindingCause::IntegrityCheckAge, position);
            self.posture_or_insert_default()?.last_integrity_check_days = Some(days);
            RetainedCoverage::record_posture(&mut self.sources)?;
        }
        Ok(())
    }

    fn apply_retained_storage(&mut self, storage: StorageRead) -> Result<()> {
        for outcome in storage.source_outcomes()? {
            RetainedCoverage::record(&mut self.sources, outcome);
        }
        self.set_spaces(crate::facts::mssql::projected_spaces(&storage));
        crate::facts::mssql::set_storage_read(self, Some(Box::new(storage)));
        Ok(())
    }

    fn apply_retained_cleanup<'a>(&mut self, rows: impl Iterator<Item = &'a crate::Observation>) -> Result<()> {
        let mut cleanup = RetainedCleanup::default();
        for row in rows {
            row.record_cleanup(&mut cleanup)?;
        }
        if let Some(oldest) = cleanup.oldest() {
            self.pressure.get_or_insert_with(Pressure::default).oldest_transaction = Some(oldest);
        }
        Ok(())
    }
}
