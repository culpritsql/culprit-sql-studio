use super::{
    BTreeMap, CapturedOperationalRead, CleanupHolder, CollectionStop, CounterUnit, MeasurementScope,
    MssqlBackupHistoryProfile, MssqlBackupRecord, MssqlBackupType, MssqlDataset, ObservationBody, OpenTransaction,
    OriginalProjection, PlanCacheUse, Pressure, Result, RetainedAccess, SnapshotDataset, SourcePartition, SourceState,
    StorageRead, TelemetryRecord, TransactionActivity, WaitClass, WaitCounterSnapshot, WaitStat, invalid,
    record_posture_collected, set_source_state, source_id,
};
use crate::evidence::NativeProjection;
use culprit_model::locate_error;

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
    let report = culprit_core::analysis::backup_history::explain(
        culprit_core::analysis::backup_history::BackupHistoryEvidence {
            source: original.source(),
            observations: &observations,
            read_complete: original.is_read_complete(),
        },
    )?;
    set_source_state(snapshot, MSSQL_BACKUP_HISTORY_SOURCE, report.source_state, original.is_read_complete());
    if !original.is_read_complete()
        || report.source_state == SourceState::Unavailable
        || report.source.error_code.is_some()
        || matches!(report.source.stopped, Some(CollectionStop::TimedOut | CollectionStop::Cancelled))
        || (report.scope.profile == MssqlBackupHistoryProfile::AzureSqlDatabase
            && report.scope.hyperscale != Some(false))
    {
        return Ok(());
    }
    let youngest_full_age = report
        .entries
        .iter()
        .filter(|entry| {
            entry.native.backup_type() == Some(MssqlBackupType::Database)
                && !matches!(&entry.native, MssqlBackupRecord::Msdb(b) if b.flags.damaged == Some(true))
        })
        .filter_map(|entry| match &entry.native {
            MssqlBackupRecord::AzureSqlDatabase(b) => Some(b.finished_without_offset.as_str()),
            MssqlBackupRecord::Msdb(b) => b.finished_without_offset.as_deref(),
        })
        .filter_map(|finished| {
            crate::posture::conservative_offset_free_age_days(finished, &report.context.observed_until)
        })
        .min_by(|a, b| a.total_cmp(b));

    let last_full_backup_days = youngest_full_age.or_else(|| {
        if report.source.stopped.is_some() {
            return None;
        }
        let created = report.scope.native_database.qualifiers.get("database_created_without_offset")?;
        let created_age = crate::posture::conservative_offset_free_age_days(created, &report.context.observed_until)?;
        (created_age > 7.0).then_some(created_age)
    });

    if let Some(days) = last_full_backup_days {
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
    let mut gauges = BTreeMap::<&str, u64>::new();
    for row in &read.observations {
        if row.source != source_id::PLAN_CACHE_USE {
            continue;
        }
        let crate::ObservationBody::CounterSample(sample) = &row.body else {
            return Err(locate_error!(invalid()));
        };
        let value = sample.value.integer().ok_or_else(|| locate_error!(invalid()))?;
        if gauges.insert(row.key.as_str(), value).is_some() {
            return Err(locate_error!(invalid()));
        }
    }
    if let (Some(&total_plans), Some(&total_bytes), Some(&adhoc_plans), Some(&adhoc_bytes)) = (
        gauges.get("plan-cache-total-entries"),
        gauges.get("plan-cache-total-bytes"),
        gauges.get("plan-cache-adhoc-lookup-one-entries"),
        gauges.get("plan-cache-adhoc-lookup-one-bytes"),
    ) {
        if adhoc_plans > total_plans || adhoc_bytes > total_bytes {
            return Err(locate_error!(invalid()));
        }
        snapshot.plan_cache = Some(PlanCacheUse {
            total_plans: total_plans as f64,
            total_bytes: total_bytes as f64,
            single_use_plans: adhoc_plans as f64,
            single_use_bytes: adhoc_bytes as f64,
        });
    }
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

impl SnapshotDataset {
    pub(super) fn retained_projector(self) -> Option<Projection> {
        match self {
            Self::Mssql(MssqlDataset::PlanCacheSummary) => Some(populate_plan_cache),
            Self::Mssql(MssqlDataset::WaitCounters) => Some(populate_wait_counters),
            Self::Mssql(MssqlDataset::BackupHistory) => Some(populate_backup_history),
            _ => None,
        }
    }
}

impl StorageRead {
    pub(super) fn install_retained_storage(self, snapshot: &mut Snapshot) {
        crate::facts::mssql::set_storage_read(snapshot, Some(Box::new(self)));
    }
}

impl CapturedOperationalRead {
    pub(super) fn apply_retained_cleanup(&self, snapshot: &mut Snapshot) {
        if snapshot.server.engine != crate::engine_ids::MSSQL {
            return;
        }
        let version_store_bytes = self.observations.iter().find_map(|row| match &row.body {
            crate::ObservationBody::CounterSample(sample)
                if row.source == source_id::VERSION_STORE && sample.unit == CounterUnit::Kibibytes =>
            {
                sample.value.integer().map(|kib| (kib as f64) * 1024.0)
            }
            _ => None,
        });
        let oldest = self.observations.iter().find_map(|row| match &row.body {
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlCleanupHorizon(horizon),
            )) => {
                let candidate = horizon.oldest_confirmed.as_ref()?;
                let seconds = candidate.age_seconds.as_deref()?.parse::<u64>().ok()? as f64;
                let wrote = candidate
                    .log_record_count
                    .as_deref()
                    .and_then(|count| count.parse::<u64>().ok())
                    .is_some_and(|count| count > 0);
                let snapshot_reader = candidate.row_version_participant || candidate.snapshot_isolation == Some(true);
                Some(OpenTransaction {
                    catalog_only: false,
                    session: candidate.session.id.clone(),
                    seconds,
                    program: candidate.program.clone(),
                    activity: if snapshot_reader && !wrote {
                        TransactionActivity::Snapshot
                    } else {
                        TransactionActivity::Reported
                    },
                    state: candidate.native_status.clone(),
                    held_bytes: version_store_bytes,
                    holder: CleanupHolder::Session,
                    xid_age: None,
                    wrote: Some(wrote),
                    database: Some(snapshot.server.database.clone()),
                })
            }
            _ => None,
        });
        if oldest.is_some() {
            let pressure = snapshot.pressure.get_or_insert_with(Pressure::default);
            pressure.oldest_transaction = oldest;
        }
    }

    pub(super) fn apply_retained_posture(
        &self,
        original: &dyn OriginalProjection<NativeProjection>,
        snapshot: &mut Snapshot,
    ) {
        self.apply_retained_cleanup(snapshot);
        if original.is_read_complete() {
            let is_azure_sql_db = original.source().partition == SourcePartition::Target;
            if let Some(days) = self.observations.iter().find_map(|row| match &row.body {
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::DatabaseProperties(props),
                )) => crate::engines::mssql_integrity_check_age_days(props, is_azure_sql_db),
                _ => None,
            }) {
                snapshot.posture_or_insert_default().last_integrity_check_days = Some(days);
                record_posture_collected(snapshot);
            }
        }
    }
}
