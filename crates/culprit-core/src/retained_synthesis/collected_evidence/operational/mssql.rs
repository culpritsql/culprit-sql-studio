use super::{
    CapturedOperationalRead, OriginalProjection, Pressure, Result, RetainedAccess, StorageRead, TelemetryRecord,
    WaitCounterSnapshot, WaitStat, invalid, record_posture_collected, set_source_state, source_id,
};
use crate::SnapshotDraft as Snapshot;
use crate::evidence::NativeProjection;
use culprit_model::locate_error;
use culprit_model::{MeasurementScope, waits::WaitClass};
use culprit_mssql::backup_history::SOURCE as MSSQL_BACKUP_HISTORY_SOURCE;
use culprit_mssql::operations::transactions::oldest_open_transaction;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::SourcePartition;

pub(super) fn populate_backup_history(
    original: &dyn OriginalProjection<NativeProjection>,
    snapshot: &mut Snapshot,
    _engine: RetainedAccess<'_>,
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
    if let Some(days) = culprit_mssql::backup_history::last_full_backup_days(&report) {
        snapshot.posture_or_insert_default().last_full_backup_days = Some(days);
        record_posture_collected(snapshot);
    }
    Ok(())
}

type Projection = fn(&dyn OriginalProjection<NativeProjection>, &mut Snapshot, RetainedAccess<'_>) -> Result<()>;

fn populate_plan_cache(
    original: &dyn OriginalProjection<NativeProjection>,
    snapshot: &mut Snapshot,
    _engine: RetainedAccess<'_>,
) -> Result<()> {
    let read = crate::retained_synthesis::original_projection::operational_read(original)?;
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
    snapshot.plan_cache = summary.map(|point| point.application());
    if let Some(coverage) = read.source_coverage(source_id::PLAN_CACHE_USE) {
        set_source_state(snapshot, source_id::PLAN_CACHE_USE, coverage.state, original.is_read_complete());
    }
    Ok(())
}

fn populate_wait_counters(
    original: &dyn OriginalProjection<NativeProjection>,
    snapshot: &mut Snapshot,
    engine: RetainedAccess<'_>,
) -> Result<()> {
    let mut rows = Vec::with_capacity(original.records().len());
    for row in original.records() {
        let TelemetryRecord::WaitCounter(obs) = &row.row().record else { return Err(locate_error!(invalid())) };
        rows.push(obs.clone());
    }
    let read = WaitCounterSnapshot::from_source(original.source(), rows, original.is_read_complete())?;
    if !read.is_valid_for(snapshot.server.engine.clone()) {
        return Err(locate_error!(invalid()));
    }
    for coverage in &read.sources {
        set_source_state(snapshot, &coverage.source, coverage.state, original.is_read_complete());
    }
    let native = crate::native_spec(engine.owner());
    let mut waits = Vec::new();
    for obs in &read.observations {
        if obs.scope != MeasurementScope::Database || obs.wait_type.starts_with("SLEEP_") {
            continue;
        }
        let wait_ms = obs.wait_time_ms.parse::<u64>().map_err(|_| locate_error!(invalid()))? as f64;
        if wait_ms <= 0.0 {
            continue;
        }
        let tasks = obs.waiting_tasks_count.parse::<u64>().map_err(|_| locate_error!(invalid()))? as f64;
        let class = native.native_wait_class(&obs.wait_type).unwrap_or(WaitClass::Other);
        waits.push(WaitStat {
            mechanism: obs.mechanism,
            category: class.category().into(),
            wait_type: Some(obs.wait_type.clone()),
            wait_ms: Some(wait_ms),
            tasks: (tasks > 0.0).then_some(tasks),
        });
    }
    waits.sort_by(|a, b| b.compare_duration(a).then_with(|| a.wait_type.cmp(&b.wait_type)));
    snapshot.waits = waits;
    snapshot.pressure.get_or_insert_with(Pressure::default).native.wait_counters = Some(Box::new(read));
    Ok(())
}

pub(super) fn retained_projector(dataset: MssqlDataset) -> Option<Projection> {
    match dataset {
        MssqlDataset::PlanCacheSummary => Some(populate_plan_cache),
        MssqlDataset::WaitCounters => Some(populate_wait_counters),
        MssqlDataset::BackupHistory => Some(populate_backup_history),
        _ => None,
    }
}
impl StorageRead {
    pub(super) fn install_retained_storage(self, snapshot: &mut Snapshot) {
        snapshot.set_spaces(self.projected_spaces());
        crate::facts::mssql::set_storage_read(snapshot, Some(Box::new(self)));
    }
}

impl CapturedOperationalRead {
    pub(super) fn apply_retained_cleanup(&self, snapshot: &mut Snapshot) -> Result<()> {
        if snapshot.server.engine != culprit_portable_roster::engine_ids::MSSQL {
            return Ok(());
        }
        let mut horizon = None;
        let mut version_store_bytes = None;
        for row in &self.observations {
            match row.source.as_str() {
                source_id::OPEN_TRANSACTIONS => {
                    let Some(crate::facts::CleanupObservation::Horizon(value)) = row.body.cleanup_observation() else {
                        return Err(locate_error!(invalid()));
                    };
                    if horizon.replace(value).is_some() {
                        return Err(locate_error!(invalid()));
                    }
                }
                source_id::VERSION_STORE => {
                    let bytes = row.retained_version_store_bytes().ok_or_else(|| locate_error!(invalid()))?;
                    if version_store_bytes.replace(bytes).is_some() {
                        return Err(locate_error!(invalid()));
                    }
                }
                _ => {}
            }
        }
        if let Some(oldest) = horizon.and_then(|point| oldest_open_transaction(point, version_store_bytes)) {
            snapshot.pressure.get_or_insert_with(Pressure::default).oldest_transaction = Some(oldest);
        }
        Ok(())
    }

    pub(super) fn apply_retained_posture(
        &self,
        original: &dyn OriginalProjection<NativeProjection>,
        snapshot: &mut Snapshot,
    ) -> Result<()> {
        self.apply_retained_cleanup(snapshot)?;
        if original.is_read_complete() {
            let is_azure_sql_db = original.source().partition == SourcePartition::Target;
            if let Some(days) = self.observations.iter().find_map(|row| match &row.body {
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::DatabaseProperties(props),
                )) => culprit_mssql::catalog::database_properties::integrity_check_age_days(props, is_azure_sql_db),
                _ => None,
            }) {
                snapshot.posture_or_insert_default().last_integrity_check_days = Some(days);
                record_posture_collected(snapshot);
            }
        }
        Ok(())
    }
}
