use super::{
    CapturedOperationalRead, OriginalProjection, Pressure, Result, StorageRead, TelemetryRecord, invalid,
    record_posture_collected, set_source_state, source_id,
};
use crate::SnapshotDraft as Snapshot;
use crate::evidence::NativeProjection;
use crate::telemetry::NativeDataset;
use culprit_evidence::original_projection::finding::OperationalEvidence;
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::{finding::FindingCause, locate_error};
use culprit_mssql::backup_history::SOURCE as MSSQL_BACKUP_HISTORY_SOURCE;
use culprit_mssql::catalog::database_properties::DATABASE_PROPERTIES_SOURCE;
use culprit_mssql::dataset::{DatabaseAnalysis, DatasetRules};
use culprit_mssql::operations::reads::cleanup::RetainedCleanup;

fn observation_position(original: &dyn OriginalProjection<NativeProjection>, source: &str, key: &str) -> Result<usize> {
    original
        .records()
        .iter()
        .position(|record| {
            record.row().record.operational().is_some_and(|point| point.source == source && point.key == key)
        })
        .ok_or_else(|| locate_error!(invalid()))
}

fn populate_backup_history(
    original: &dyn OriginalProjection<NativeProjection>,
    snapshot: &mut Snapshot,
    measured: &mut OperationalEvidence,
) -> Result<()> {
    let mut observations = Vec::with_capacity(original.records().len());
    for row in original.records() {
        let TelemetryRecord::Operational(obs) = &row.row().record else { return Err(locate_error!(invalid())) };
        observations.push(obs);
    }
    let report = crate::analysis::backup_history::explain(crate::analysis::backup_history::BackupHistoryEvidence {
        source: original.source(),
        observations: &observations,
        read_complete: original.is_read_complete(),
    })?;
    set_source_state(snapshot, MSSQL_BACKUP_HISTORY_SOURCE, report.source_state, original.is_read_complete());
    if let Some(age) = culprit_mssql::backup_history::last_full_backup(&report) {
        if let Some(key) = age.observation_key {
            let position = observation_position(original, MSSQL_BACKUP_HISTORY_SOURCE, key)?;
            measured.record(FindingCause::FullBackupAge, position);
        }
        snapshot.posture_or_insert_default().last_full_backup_days = Some(age.days);
        record_posture_collected(snapshot);
    }
    Ok(())
}

type Projection = fn(&dyn OriginalProjection<NativeProjection>, &mut Snapshot, &mut OperationalEvidence) -> Result<()>;

fn populate_plan_cache(
    original: &dyn OriginalProjection<NativeProjection>,
    snapshot: &mut Snapshot,
    measured: &mut OperationalEvidence,
) -> Result<()> {
    let read = CapturedRows::<crate::Observation>::reconstruct(original)?;
    let header = read.description.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    let samples = read.observations.iter().map(|row| {
        let crate::ObservationBody::CounterSample(sample) = &row.body else { return None };
        (row.key == sample.key
            && row.scope == sample.scope
            && row.identity.is_none()
            && row.window.is_none()
            && row.coverage.is_none())
        .then_some(sample)
    });
    let summary =
        culprit_mssql::plan_cache::summary::PlanCacheSummary::retained(&header.sources, samples, read.read_complete)?;
    if summary.is_some() {
        for (position, row) in original.records().iter().enumerate() {
            if let Some(point) = row.row().record.operational()
                && point.source == source_id::PLAN_CACHE_USE
                && let crate::ObservationBody::CounterSample(sample) = &point.body
                && culprit_mssql::plan_cache::summary::supports_advice(sample)
            {
                measured.record(FindingCause::PlanCache, position);
            }
        }
    }
    snapshot.plan_cache = summary.map(|point| point.application());
    if let Some(coverage) = read.source_coverage(source_id::PLAN_CACHE_USE) {
        set_source_state(snapshot, source_id::PLAN_CACHE_USE, coverage.state, original.is_read_complete());
    }
    Ok(())
}

fn populate_wait_counters(
    original: &dyn OriginalProjection<NativeProjection>,
    snapshot: &mut Snapshot,
    measured: &mut OperationalEvidence,
) -> Result<()> {
    let mut rows = Vec::with_capacity(original.records().len());
    for (position, row) in original.records().iter().enumerate() {
        let TelemetryRecord::WaitCounter(obs) = &row.row().record else { return Err(locate_error!(invalid())) };
        if culprit_mssql::activity::waits::supports_synchronous_refresh(obs) {
            measured.record(FindingCause::SynchronousStatisticsRefresh, position);
        }
        rows.push(obs.clone());
    }
    let read = original.source().wait_counter_snapshot(rows, original.is_read_complete())?;
    let checked = crate::telemetry::checked_wait_counters(&read, &snapshot.server.engine)
        .ok_or_else(|| locate_error!(invalid()))?;
    snapshot.waits = culprit_mssql::activity::waits::database_waits(&checked)?;
    for coverage in &read.sources {
        set_source_state(snapshot, &coverage.source, coverage.state, original.is_read_complete());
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
    fn apply_retained_storage(&mut self, read: &CapturedOperationalRead, complete: bool) -> Result<()> {
        let Some(header) = read.description.observation.snapshot() else {
            return Ok(());
        };
        if !header.sources.iter().any(|entry| StorageRead::recognizes(&entry.source)) {
            return Ok(());
        }
        let storage = StorageRead::from_source(&read.description, read.observations.clone(), read.read_complete)?;
        for coverage in &storage.sources {
            set_source_state(self, &coverage.source, coverage.state, complete);
        }
        self.set_spaces(crate::facts::mssql::projected_spaces(&storage));
        crate::facts::mssql::set_storage_read(self, Some(Box::new(storage)));
        Ok(())
    }

    pub(super) fn apply_cleanup_snapshot(&mut self, read: &CapturedOperationalRead) -> Result<()> {
        if self.server.engine != culprit_portable_roster::engine_ids::MSSQL {
            return Ok(());
        }
        let header = read.description.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
        for coverage in &header.sources {
            if culprit_mssql::operations::reads::cleanup::CleanupFamily::declared(&coverage.source).is_some() {
                set_source_state(self, &coverage.source, coverage.state, read.read_complete);
            }
        }
        self.apply_retained_cleanup(read)
    }

    fn apply_retained_cleanup(&mut self, read: &CapturedOperationalRead) -> Result<()> {
        if self.server.engine != culprit_portable_roster::engine_ids::MSSQL {
            return Ok(());
        }
        let mut cleanup = RetainedCleanup::default();
        for row in &read.observations {
            row.record_cleanup(&mut cleanup)?;
        }
        if let Some(oldest) = cleanup.oldest() {
            self.pressure.get_or_insert_with(Pressure::default).oldest_transaction = Some(oldest);
        }
        Ok(())
    }

    pub(super) fn apply_retained_posture(
        &mut self,
        original: &dyn OriginalProjection<NativeProjection>,
        read: &CapturedOperationalRead,
        measured: &mut OperationalEvidence,
    ) -> Result<()> {
        self.apply_retained_storage(read, original.is_read_complete())?;
        self.apply_retained_cleanup(read)?;
        let Some(point) = read.observations.iter().find(|row| row.source == DATABASE_PROPERTIES_SOURCE) else {
            return Ok(());
        };
        let properties =
            crate::telemetry::database_properties_read(&read.description, &read.observations, read.read_complete)?;
        if let Some(days) = properties.retained_integrity_check_days() {
            let position = observation_position(original, &point.source, &point.key)?;
            measured.record(FindingCause::IntegrityCheckAge, position);
            self.posture_or_insert_default().last_integrity_check_days = Some(days);
            record_posture_collected(self);
        }
        Ok(())
    }
}
