use super::*;

pub(super) fn populate_backup_history(original: &dyn OriginalProjection, snapshot: &mut Snapshot) -> Result<()> {
    let mut observations = Vec::with_capacity(original.records().len());
    for row in original.records() {
        let TelemetryRecord::Operational(obs) = &row.row().record else { return Err(invalid()) };
        observations.push(obs);
    }
    let report = culprit_checks::backup_history::explain(culprit_checks::backup_history::BackupHistoryEvidence {
        source: original.source(),
        observations: &observations,
        read_complete: original.is_read_complete(),
    })?;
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
            culprit_core::posture::conservative_offset_free_age_days(finished, &report.context.observed_until)
        })
        .min_by(|a, b| a.total_cmp(b));

    let last_full_backup_days = youngest_full_age.or_else(|| {
        if report.source.stopped.is_some() {
            return None;
        }
        let created = report.scope.native_database.qualifiers.get("database_created_without_offset")?;
        let created_age =
            culprit_core::posture::conservative_offset_free_age_days(created, &report.context.observed_until)?;
        (created_age > 7.0).then_some(created_age)
    });

    if let Some(days) = last_full_backup_days {
        snapshot.posture_or_insert_default().last_full_backup_days = Some(days);
        record_posture_collected(snapshot);
    }
    Ok(())
}

pub(super) fn apply_cleanup_facts(observations: &[culprit_core::Observation], snapshot: &mut Snapshot) {
    if snapshot.server.engine != culprit_core::Engine::Mssql {
        return;
    }
    let version_store_bytes = observations.iter().find_map(|row| match &row.body {
        culprit_core::ObservationBody::CounterSample(sample)
            if row.source == source_id::VERSION_STORE && sample.unit == CounterUnit::Kibibytes =>
        {
            sample.value.integer().map(|kib| (kib as f64) * 1024.0)
        }
        _ => None,
    });
    let oldest = observations.iter().find_map(|row| match &row.body {
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlCleanupHorizon(horizon),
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
                activity: archived_activity(candidate, snapshot_reader, wrote),
                state: candidate.native_status.clone(),
                // As in a scan: the database's version-store size is not bytes held by a shrink batch.
                held_bytes: version_store_bytes.filter(|_| candidate.maintenance.is_none()),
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

fn archived_activity(
    candidate: &culprit_core::telemetry::MssqlCleanupTransaction,
    snapshot_reader: bool,
    wrote: bool,
) -> TransactionActivity {
    if candidate.maintenance == Some(culprit_core::telemetry::MssqlMaintenanceCommand::ShrinkFile) {
        TransactionActivity::ShrinkingFile
    } else if snapshot_reader && !wrote {
        TransactionActivity::Snapshot
    } else {
        TransactionActivity::Reported
    }
}

pub(super) fn apply_posture(
    original: &dyn OriginalProjection,
    read: &CapturedOperationalRead,
    snapshot: &mut Snapshot,
) {
    apply_cleanup_facts(&read.observations, snapshot);
    if original.is_read_complete() {
        let is_azure_sql_db = original.source().partition == SourcePartition::Target;
        if let Some(days) = read.observations.iter().find_map(|row| match &row.body {
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::DatabaseProperties(props),
            )) => culprit_core::engines::mssql_integrity_check_age_days(props, is_azure_sql_db),
            _ => None,
        }) {
            snapshot.posture_or_insert_default().last_integrity_check_days = Some(days);
            record_posture_collected(snapshot);
        }
    }
}

type Projection = fn(&dyn OriginalProjection, &mut Snapshot) -> Result<()>;
pub(super) fn projector(dataset: MssqlDataset) -> Option<Projection> {
    match dataset {
        MssqlDataset::PlanCacheSummary => Some(populate_plan_cache),
        MssqlDataset::WaitCounters => Some(populate_wait_counters),
        MssqlDataset::BackupHistory => Some(populate_backup_history),
        _ => None,
    }
}

fn populate_plan_cache(original: &dyn OriginalProjection, snapshot: &mut Snapshot) -> Result<()> {
    let read = original.operational_read()?;
    let mut gauges = BTreeMap::<&str, u64>::new();
    for row in &read.observations {
        if row.source != source_id::PLAN_CACHE_USE {
            continue;
        }
        let culprit_core::ObservationBody::CounterSample(sample) = &row.body else { return Err(invalid()) };
        let value = sample.value.integer().ok_or_else(invalid)?;
        if gauges.insert(row.key.as_str(), value).is_some() {
            return Err(invalid());
        }
    }
    if let (Some(&total_plans), Some(&total_bytes), Some(&adhoc_plans), Some(&adhoc_bytes)) = (
        gauges.get("plan-cache-total-entries"),
        gauges.get("plan-cache-total-bytes"),
        gauges.get("plan-cache-adhoc-lookup-one-entries"),
        gauges.get("plan-cache-adhoc-lookup-one-bytes"),
    ) {
        if adhoc_plans > total_plans || adhoc_bytes > total_bytes {
            return Err(invalid());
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

fn populate_wait_counters(original: &dyn OriginalProjection, snapshot: &mut Snapshot) -> Result<()> {
    let mut rows = Vec::with_capacity(original.records().len());
    for row in original.records() {
        let TelemetryRecord::WaitCounter(obs) = &row.row().record else { return Err(invalid()) };
        rows.push(obs.clone());
    }
    let read = WaitCounterSnapshot::from_source(original.source(), rows, original.is_read_complete())?;
    if !read.is_valid_for(snapshot.server.engine) {
        return Err(invalid());
    }
    for coverage in &read.sources {
        set_source_state(snapshot, &coverage.source, coverage.state, original.is_read_complete());
    }
    let mut waits = Vec::new();
    for obs in &read.observations {
        if obs.scope != MeasurementScope::Database || obs.wait_type.starts_with("SLEEP_") {
            continue;
        }
        let wait_ms = obs.wait_time_ms.parse::<u64>().map_err(|_| invalid())? as f64;
        if wait_ms <= 0.0 {
            continue;
        }
        let tasks = obs.waiting_tasks_count.parse::<u64>().map_err(|_| invalid())? as f64;
        let category = if let Some(mechanism) = obs.mechanism {
            mechanism.class().category()
        } else if matches!(
            obs.wait_type.as_str(),
            "WAIT_ON_SYNC_STATISTICS_REFRESH" | "RESOURCE_SEMAPHORE_QUERY_COMPILE"
        ) {
            "Compilation"
        } else {
            "Other"
        };
        waits.push(WaitStat {
            mechanism: obs.mechanism,
            category: category.into(),
            wait_type: Some(obs.wait_type.clone()),
            wait_ms,
            tasks: (tasks > 0.0).then_some(tasks),
        });
    }
    waits.sort_by(|a, b| b.wait_ms.total_cmp(&a.wait_ms).then_with(|| a.wait_type.cmp(&b.wait_type)));
    snapshot.waits = waits;
    snapshot.pressure.get_or_insert_with(Pressure::default).wait_counters = Some(Box::new(read));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::telemetry::{MssqlCleanupTransaction, MssqlMaintenanceCommand, NativeActivityIdentity};

    fn archived(maintenance: Option<MssqlMaintenanceCommand>) -> MssqlCleanupTransaction {
        let identity =
            |id: &str| NativeActivityIdentity { id: id.into(), generation: "2020-01-01T10:00:00.003".into() };
        MssqlCleanupTransaction {
            session: identity("57"),
            transaction: identity("42"),
            observed_time_without_offset: "2020-01-01T11:00:00.003".into(),
            age_seconds: Some("3600".into()),
            program: None,
            native_status: Some("running".into()),
            log_record_count: Some("0".into()),
            log_bytes_used: Some("0".into()),
            begin_lsn: None,
            row_version_participant: false,
            snapshot_isolation: None,
            transaction_sequence_number: None,
            versioning_age_seconds: None,
            maintenance,
        }
    }

    fn replayed(maintenance: Option<MssqlMaintenanceCommand>) -> OpenTransaction {
        let mut transaction = archived(maintenance);
        if maintenance.is_none() {
            transaction.log_record_count = Some("12".into());
        }
        let store = culprit_core::telemetry::NativeCounterSample::gauge(
            "tempdb-version-store",
            3 * 1024 * 1024,
            CounterUnit::Kibibytes,
            culprit_core::MeasurementScope::Database,
            "sys.dm_tran_version_store_space_usage",
            "reserved_space_kb",
        );
        let observations = [
            culprit_core::Observation::sample(
                source_id::VERSION_STORE,
                "tempdb-version-store",
                culprit_core::ObservationBody::CounterSample(store),
            ),
            culprit_core::Observation::sample(
                source_id::OPEN_TRANSACTIONS,
                "oldest-cleanup-transaction",
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlCleanupHorizon(culprit_core::telemetry::MssqlCleanupHorizon {
                        oldest_confirmed: Some(Box::new(transaction)),
                        oldest_unattributed_versioning: None,
                    }),
                )),
            ),
        ];
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
        apply_cleanup_facts(&observations, &mut snapshot);
        snapshot.pressure.unwrap().oldest_transaction.unwrap()
    }

    #[test]
    fn a_replayed_shrink_batch_keeps_the_scans_activity_without_the_databases_version_store_bytes() {
        let batch = replayed(Some(MssqlMaintenanceCommand::ShrinkFile));
        assert_eq!(batch.activity, TransactionActivity::ShrinkingFile);
        assert_eq!(batch.held_bytes, None, "a scan never attributes the version store to a shrink batch");
        let logged = replayed(None);
        assert_eq!(logged.activity, TransactionActivity::Reported);
        assert_eq!(logged.held_bytes, Some(3.0 * 1024.0 * 1024.0 * 1024.0));
    }

    #[test]
    fn an_archived_shrink_batch_replays_as_the_same_activity_a_scan_reports() {
        let batch = archived(Some(MssqlMaintenanceCommand::ShrinkFile));
        assert_eq!(archived_activity(&batch, false, false), TransactionActivity::ShrinkingFile);
        assert_eq!(archived_activity(&archived(None), false, true), TransactionActivity::Reported);
        assert_eq!(archived_activity(&archived(None), true, false), TransactionActivity::Snapshot);
    }
}
