//! Pure projection of non-query window telemetry captures (resources, waits, activity, deadlocks, replication,
//! storage, memory clerks, memory grants, spills, scheduled jobs, and schema catalogs).
use super::*;
use culprit_core::evidence::EvidenceCapture;

use culprit_core::{
    Deadlock, MeasurementScope, ResetMarker, ResourceSample, WindowActivityPoint, WindowJobsPoint,
    WindowMemoryClerkPoint, WindowReplicationPoint, WindowResourceCapture, WindowSchemaCatalog, WindowStoragePoint,
    WindowTelemetry, WindowWaitDelta, WindowWaitInterval,
    telemetry::{ActivityWaitOwner, SnapshotDataset, TelemetryCollection, WaitCounterObservation},
};
use std::collections::{BTreeMap, BTreeSet};

const MAX_WAIT_DELTAS_PER_INTERVAL: usize = 32;

pub(super) fn project(
    captures: &[&EvidenceCapture],
    roster: &culprit_core::Roster,
    check_cancelled: &dyn Fn() -> Result<()>,
) -> Result<Option<WindowTelemetry>> {
    let mut telemetry = WindowTelemetry::default();
    let mut seen_deadlocks = BTreeSet::new();

    type WaitPoint<'a> = (
        DiagnosticCaptureRef,
        String,
        String,
        bool,
        culprit_core::ResolvedEngine,
        MeasurementScope,
        Vec<&'a WaitCounterObservation>,
    );
    let mut wait_groups: BTreeMap<String, Vec<WaitPoint<'_>>> = BTreeMap::new();
    let mut schema_heads: Vec<(SnapshotDataset, (String, String), &EvidenceCapture)> = Vec::new();

    for capture in captures {
        check_cancelled()?;
        let source = capture.source();
        let blocking = if capture.families().contains(&EvidenceFamily::ActivityObservations)
            && source.observation.activity_blocking_result().is_some()
        {
            Some(*culprit_synthesis::collected_resources::blocking_in(capture, roster)?.report)
        } else {
            None
        };
        super::super::admit_capture(capture, roster)?;
        let owner = roster.require(&source.target.engine())?;
        let native_clock = culprit_core::window_native_clock(source);

        if let Some(projection) = culprit_synthesis::collected_evidence::native_operations::for_source(source) {
            projection.append_window(capture, super::reference(capture)?, &mut telemetry)?;
        }
        if capture.is_read_complete()
            && let Some(snap) = source.observation.snapshot()
            && matches!(
                snap.dataset,
                SnapshotDataset::Tables
                    | SnapshotDataset::Indexes
                    | SnapshotDataset::Columns
                    | SnapshotDataset::ForeignKeys
            )
        {
            let (f, u) = clock_sort_key(&native_clock);
            let key = (f.to_owned(), u.to_owned());
            if let Some(existing) = schema_heads.iter_mut().find(|(ds, _, _)| *ds == snap.dataset) {
                if key >= existing.1 {
                    *existing = (snap.dataset, key, *capture);
                }
            } else {
                schema_heads.push((snap.dataset, key, *capture));
            }
        }

        if capture.families().contains(&EvidenceFamily::ResourceSamples)
            && source.observation.collection() == TelemetryCollection::ResourceHistory
        {
            let mut samples = Vec::new();
            for record in capture.records() {
                if let TelemetryRecord::ResourceSample(measurement) = &record.row().record {
                    samples.push(ResourceSample::from_measurement(measurement.clone()));
                }
            }
            if !samples.is_empty() {
                samples.sort_by(|a, b| a.at.cmp(&b.at));
                telemetry.resources.push(WindowResourceCapture {
                    original: super::reference(capture)?,
                    native_clock: native_clock.clone(),
                    read_complete: capture.is_read_complete(),
                    samples,
                });
            }
        }

        if capture.families().contains(&EvidenceFamily::ActivityObservations) && source.observation.activity().is_some()
        {
            let mut active_sessions = 0u32;
            let mut blocked_sessions = 0u32;
            let mut idle_in_transaction_sessions = 0u32;
            let mut waiting_on_lock_sessions = 0u32;
            let mut max_elapsed_ms: Option<u64> = None;
            let mut max_wait_ms: Option<u64> = None;
            let mut max_transaction_age_ms: Option<u64> = None;

            for record in capture.records() {
                let TelemetryRecord::Activity(obs) = &record.row().record else { continue };
                if !obs.idle {
                    active_sessions = active_sessions.saturating_add(1);
                }
                let has_blocker =
                    obs.wait.as_ref().is_some_and(|wait| wait.owners.iter().any(ActivityWaitOwner::is_blocker));
                if has_blocker || obs.waiting_on_lock == Some(true) {
                    blocked_sessions = blocked_sessions.saturating_add(1);
                }
                if obs.idle
                    && (obs.open_transactions.is_some_and(|count| count > 0) || obs.transaction_age_ms.is_some())
                {
                    idle_in_transaction_sessions = idle_in_transaction_sessions.saturating_add(1);
                }
                if obs.waiting_on_lock == Some(true) {
                    waiting_on_lock_sessions = waiting_on_lock_sessions.saturating_add(1);
                }
                if let Some(ms) = obs.elapsed_ms.as_deref().and_then(|value| value.parse::<u64>().ok()) {
                    max_elapsed_ms = Some(max_elapsed_ms.map_or(ms, |prev| prev.max(ms)));
                }
                if let Some(ms) = obs
                    .wait
                    .as_ref()
                    .and_then(|wait| wait.elapsed_ms.as_deref())
                    .and_then(|value| value.parse::<u64>().ok())
                {
                    max_wait_ms = Some(max_wait_ms.map_or(ms, |prev| prev.max(ms)));
                }
                if let Some(ms) = obs.transaction_age_ms.as_deref().and_then(|value| value.parse::<u64>().ok()) {
                    max_transaction_age_ms = Some(max_transaction_age_ms.map_or(ms, |prev| prev.max(ms)));
                }
            }

            telemetry.activity.push(WindowActivityPoint {
                original: super::reference(capture)?,
                native_clock: native_clock.clone(),
                read_complete: capture.is_read_complete(),
                active_sessions,
                blocked_sessions,
                idle_in_transaction_sessions,
                waiting_on_lock_sessions,
                max_elapsed_ms,
                max_wait_ms,
                max_transaction_age_ms,
                blocking,
            });
        }

        if source.observation.collection() == TelemetryCollection::DeadlockHistory {
            for record in capture.records() {
                if let TelemetryRecord::Deadlock(event) = &record.row().record {
                    let mut deadlock = Deadlock::new(
                        &source.source,
                        Some(event.at.clone()),
                        event.processes.clone(),
                        event.resources.clone(),
                    );
                    deadlock.pattern = event.pattern;
                    culprit_core::deadlock::classify_in(owner.spec(), &mut deadlock);
                    if seen_deadlocks.insert(deadlock.id.clone()) {
                        telemetry.deadlocks.push(deadlock);
                    }
                }
            }
        }

        if capture.families().contains(&EvidenceFamily::ReplicationSamples)
            && source.observation.snapshot().is_some_and(|snap| snap.dataset == SnapshotDataset::Replication)
            && let Ok(analysis) = culprit_synthesis::collected_resources::replication(capture)
        {
            telemetry.replication.push(WindowReplicationPoint {
                original: super::reference(capture)?,
                native_clock: native_clock.clone(),
                read_complete: capture.is_read_complete(),
                report: analysis.report,
            });
        }

        if capture.families().contains(&EvidenceFamily::OperationalSamples)
            && let Some(snap) = source.observation.snapshot()
        {
            match snap.dataset {
                SnapshotDataset::Operational => {
                    if let Ok(analysis) = culprit_synthesis::collected_resources::storage(capture) {
                        telemetry.storage.push(WindowStoragePoint {
                            original: super::reference(capture)?,
                            native_clock: native_clock.clone(),
                            read_complete: capture.is_read_complete(),
                            report: *analysis.report,
                        });
                    }
                    if let Ok(analysis) = culprit_synthesis::collected_resources::memory_clerks(capture) {
                        telemetry.memory_clerks.push(WindowMemoryClerkPoint {
                            original: super::reference(capture)?,
                            native_clock: native_clock.clone(),
                            read_complete: capture.is_read_complete(),
                            report: *analysis.report,
                        });
                    }
                }
                SnapshotDataset::Mssql(dataset) => {
                    super::mssql::append_operational(dataset, capture, captures, &native_clock, roster, &mut telemetry)?
                }
                SnapshotDataset::Mysql(dataset) => {
                    super::mysql::append_operational(dataset, capture, &native_clock, &mut telemetry)?
                }
                SnapshotDataset::Jobs => {
                    if let Ok(analysis) = culprit_synthesis::collected_resources::jobs_in(capture, roster) {
                        telemetry.jobs.push(WindowJobsPoint {
                            original: super::reference(capture)?,
                            native_clock: native_clock.clone(),
                            read_complete: capture.is_read_complete(),
                            report: analysis.report,
                        });
                    }
                }
                _ => {}
            }
        }

        if capture.families().contains(&EvidenceFamily::WaitCounterSamples)
            && source.observation.snapshot().is_some_and(|snap| {
                snap.dataset.stream() == culprit_core::telemetry::TelemetryStream::WaitCounterSamples
            })
            && let WindowNativeClock::Observation { from, until } | WindowNativeClock::Interval { from, until } =
                &native_clock
        {
            let mut rows = Vec::new();
            for record in capture.records() {
                if let TelemetryRecord::WaitCounter(row) = &record.row().record {
                    rows.push(row);
                }
            }
            if !rows.is_empty() {
                let original = super::reference(capture)?;
                let group_key = original.source_scope_id.clone();
                let scope = rows.first().map_or(source.target.measurement_scope(), |row| row.scope);
                wait_groups.entry(group_key).or_default().push((
                    original,
                    from.clone(),
                    until.clone(),
                    capture.is_read_complete(),
                    owner,
                    scope,
                    rows,
                ));
            }
        }
    }

    for points in wait_groups.values_mut() {
        check_cancelled()?;
        points.sort_by(|a, b| (&a.1, &a.2, &a.0.manifest_sha256).cmp(&(&b.1, &b.2, &b.0.manifest_sha256)));
        for pair in points.windows(2) {
            let [prev, curr] = pair else { continue };
            if prev.2 > curr.1 || (prev.1 == curr.1 && prev.2 == curr.2) {
                continue;
            }
            let mut baseline_map = BTreeMap::new();
            for row in &prev.6 {
                if row.reset != ResetMarker::Unknown {
                    baseline_map.insert((row.source.as_str(), row.wait_type.as_str()), *row);
                }
            }
            let mut waits = Vec::new();
            let native = culprit_core::native_spec(curr.4);
            for row in &curr.6 {
                if row.reset == ResetMarker::Unknown {
                    continue;
                }
                let Some(before) = baseline_map
                    .get(&(row.source.as_str(), row.wait_type.as_str()))
                    .filter(|before| before.scope == row.scope && before.reset == row.reset)
                else {
                    continue;
                };
                let (Some(curr_wait), Some(prev_wait)) =
                    (row.wait_time_ms.parse::<u64>().ok(), before.wait_time_ms.parse::<u64>().ok())
                else {
                    continue;
                };
                let (Some(curr_sig), Some(prev_sig)) =
                    (row.signal_wait_time_ms.parse::<u64>().ok(), before.signal_wait_time_ms.parse::<u64>().ok())
                else {
                    continue;
                };
                let (Some(curr_tasks), Some(prev_tasks)) =
                    (row.waiting_tasks_count.parse::<u64>().ok(), before.waiting_tasks_count.parse::<u64>().ok())
                else {
                    continue;
                };
                if curr_wait < prev_wait || curr_sig < prev_sig || curr_tasks < prev_tasks {
                    continue;
                }
                let wait_ms = (curr_wait - prev_wait) as f64;
                let waiting_tasks = (curr_tasks - prev_tasks) as f64;
                if wait_ms <= 0.0 && waiting_tasks <= 0.0 {
                    continue;
                }
                let category = row
                    .mechanism
                    .map(|mechanism| mechanism.class())
                    .or_else(|| native.native_wait_class(&row.wait_type))
                    .map_or_else(|| "Other".to_owned(), |class| class.category().to_owned());
                waits.push(WindowWaitDelta {
                    category,
                    wait_type: Some(row.wait_type.clone()),
                    wait_ms,
                    signal_wait_ms: (curr_sig - prev_sig) as f64,
                    waiting_tasks,
                    max_wait_ms: row.max_wait_time_ms.parse::<u64>().ok(),
                });
            }
            if !waits.is_empty() {
                waits.sort_by(|a, b| b.wait_ms.total_cmp(&a.wait_ms));
                waits.truncate(MAX_WAIT_DELTAS_PER_INTERVAL);
                telemetry.wait_intervals.push(WindowWaitInterval {
                    baseline: prev.0.clone(),
                    current: curr.0.clone(),
                    from: prev.2.clone(),
                    until: curr.2.clone(),
                    scope: curr.5,
                    read_complete: prev.3 && curr.3,
                    waits,
                });
            }
        }
    }

    if !schema_heads.is_empty() {
        let mut catalog = WindowSchemaCatalog::default();
        for (dataset, (_, until), cap) in schema_heads {
            if !until.is_empty() && catalog.observed_at.as_deref().is_none_or(|prev| until.as_str() > prev) {
                catalog.observed_at = Some(until);
            }
            for record in cap.records() {
                project_schema(&mut catalog, dataset, &record.row().record);
            }
        }
        catalog.tables.sort_by(|a, b| (&a.schema, &a.name).cmp(&(&b.schema, &b.name)));
        catalog.indexes.sort_by(|a, b| (&a.schema, &a.table, &a.name).cmp(&(&b.schema, &b.table, &b.name)));
        catalog.columns.sort_by(|a, b| (&a.schema, &a.table, a.ordinal).cmp(&(&b.schema, &b.table, b.ordinal)));
        catalog.foreign_keys.sort_by(|a, b| (&a.schema, &a.table, &a.name).cmp(&(&b.schema, &b.table, &b.name)));
        if !catalog.is_empty() {
            telemetry.schema = Some(catalog);
        }
    }

    telemetry.resources.sort_by(|a, b| clock_sort_key(&a.native_clock).cmp(&clock_sort_key(&b.native_clock)));
    telemetry.activity.sort_by(|a, b| clock_sort_key(&a.native_clock).cmp(&clock_sort_key(&b.native_clock)));
    telemetry.replication.sort_by(|a, b| clock_sort_key(&a.native_clock).cmp(&clock_sort_key(&b.native_clock)));
    telemetry.storage.sort_by(|a, b| clock_sort_key(&a.native_clock).cmp(&clock_sort_key(&b.native_clock)));
    telemetry.memory_clerks.sort_by(|a, b| clock_sort_key(&a.native_clock).cmp(&clock_sort_key(&b.native_clock)));
    telemetry.memory_grants.sort_by(|a, b| clock_sort_key(&a.native_clock).cmp(&clock_sort_key(&b.native_clock)));
    telemetry.spills.sort_by(|a, b| clock_sort_key(&a.native_clock).cmp(&clock_sort_key(&b.native_clock)));
    telemetry.jobs.sort_by(|a, b| clock_sort_key(&a.native_clock).cmp(&clock_sort_key(&b.native_clock)));
    telemetry.deadlocks.sort_by(|a, b| b.at.cmp(&a.at));
    telemetry.wait_intervals.sort_by(|a, b| (&a.from, &a.until).cmp(&(&b.from, &b.until)));

    if telemetry.is_empty() { Ok(None) } else { Ok(Some(telemetry)) }
}

fn clock_sort_key(clock: &WindowNativeClock) -> (&str, &str) {
    match clock {
        WindowNativeClock::Interval { from, until } | WindowNativeClock::Observation { from, until } => (from, until),
        WindowNativeClock::Unknown => ("", ""),
    }
}

fn project_schema(catalog: &mut WindowSchemaCatalog, dataset: SnapshotDataset, record: &TelemetryRecord) {
    use culprit_core::{facts::EngineFact, telemetry::ObjectDefinitionFact};
    let fact = match record {
        TelemetryRecord::Operational(row) => row.body.engine_fact(),
        TelemetryRecord::ObjectDefinition(row) => match &row.fact {
            ObjectDefinitionFact::Engine(fact) => Some(fact),
            _ => None,
        },
        _ => None,
    };
    let Some(fact) = fact else { return };
    match fact {
        EngineFact::Mssql(fact) => super::mssql::project_schema(catalog, dataset, fact),
        EngineFact::Postgres(fact) => super::postgres::project_schema(catalog, dataset, fact),
        EngineFact::Mysql(fact) => super::mysql::project_schema(catalog, dataset, fact),
        EngineFact::Yugabyte(fact) => super::yugabyte::project_schema(catalog, dataset, fact),
        EngineFact::Clickhouse(fact) => super::clickhouse::project_schema(catalog, dataset, fact),
        EngineFact::Sqlite(fact) => super::sqlite::project_schema(catalog, dataset, fact),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{EvidenceRequest, EvidenceService};
    use culprit_core::evidence::test_support;
    use culprit_evidence::analytical::evidence::EvidenceReadBudget;
    use culprit_evidence::analytical::evidence::EvidenceReader;
    use culprit_evidence::analytical::evidence::RecoveryPayloadBudget;
    use culprit_evidence::analytical::indexes::ProjectionIndexes;
    use culprit_read::cancellation::CollectionCancellation;
    use std::sync::Arc;

    async fn read_capture(
        source: culprit_core::telemetry::CollectionDescription,
        rows: Vec<culprit_core::telemetry::TelemetryRecord>,
        sequence: u64,
        families: &[EvidenceFamily],
    ) -> EvidenceCapture {
        let fixture = test_support::ReadOnlyFixture::capture_at(
            source,
            rows,
            sequence,
            "2020-01-01T12:00:00Z",
            "2020-01-01T12:00:01Z",
        )
        .await;
        let reader = EvidenceReader::new(fixture.store.clone(), Arc::new(ProjectionIndexes::new(fixture.transport())));
        let service = EvidenceService {
            pipeline: Arc::new(culprit_checks::Pipeline::builtin()),
            roster: Arc::new(culprit_portable_roster::builtin_roster()),
            recovery: fixture.transport(),
            contract: fixture.contract.clone(),
            reader,
        };
        let request = EvidenceRequest {
            range_id: fixture.manifest.range_id.clone(),
            families: families.to_vec(),
            budget: EvidenceReadBudget {
                recovery_payloads: Some(RecoveryPayloadBudget::default()),
                ..Default::default()
            },
        };
        service.read(&request, &CollectionCancellation::default()).await.unwrap()
    }

    #[tokio::test]
    async fn window_blocking_refuses_an_excluded_capture_before_projecting_activity() {
        let (source, rows) = test_support::blocking_evidence(test_support::BlockingCase::Matched);
        let id = source.target.engine();
        let capture = read_capture(source, rows, 970_009, &[EvidenceFamily::ActivityObservations]).await;
        let full = culprit_portable_roster::builtin_roster();
        let projected = project(&[&capture], &full, &|| Ok(())).unwrap().unwrap();
        let blocking = projected.activity[0].blocking.as_ref().unwrap();
        assert_eq!(blocking.context.target.engine(), id);
        let roster = culprit_portable_roster::builtin_subset(&[culprit_core::engine_ids::SQLITE]).unwrap();
        let expected = roster.require(&id).unwrap_err();
        let error = project(&[&capture], &roster, &|| Ok(())).unwrap_err();
        assert_eq!((error.code, error.message, error.hint), (expected.code, expected.message, expected.hint));
    }

    #[tokio::test]
    async fn sql_server_wait_deltas_keep_the_scan_categories() {
        use culprit_core::telemetry::{SourceObservation, StateSourceCoverage};

        let expected = BTreeMap::from([
            ("ASYNC_NETWORK_IO", "Network"),
            ("BMPBUILD", "Parallelism"),
            ("CMEMTHREAD_FUTURE", "Other"),
            ("CXSYNC_CONSUMER", "Parallelism"),
            ("EXCHANGE", "Parallelism"),
            ("HADR_SYNC_COMMIT", "Log"),
            ("HTREPARTITION", "Parallelism"),
            ("HTTP_ENDPOINT_COLLCREATE", "Other"),
            ("HTTP_ENUMERATION", "Other"),
            ("HTTP_START", "Other"),
            ("HTTP_STORAGE_CONNECTION", "Other"),
            ("LOG_RATE_GOVERNOR", "Log"),
            ("NET_WAITFOR_PACKET", "Network"),
            ("POOL_LOG_RATE_GOVERNOR", "Log"),
            ("RBIO_RG_STORAGE", "Log Governance"),
            ("RESOURCE_GOVERNOR_IDLE", "CPU"),
            ("RESOURCE_SEMAPHORE_QUERY_COMPILE", "Compilation"),
            ("RESOURCE_SEMAPHORE_QUERY_COMPILE_FUTURE", "Memory"),
            ("UNKNOWN_WAIT", "Other"),
            ("WAIT_ON_SYNC_STATISTICS_REFRESH", "Compilation"),
        ]);
        let mut captures = Vec::new();
        for (sequence, observed_at, total_ms) in
            [(970_007, "2020-01-01T12:00:00.1Z", "10"), (970_008, "2020-01-01T12:00:00.2Z", "15")]
        {
            let (mut source, _) = test_support::rbio_wait_evidence();
            let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
            snapshot.observed_from = observed_at.into();
            snapshot.observed_until = observed_at.into();
            snapshot.records = expected.len() as u32;
            snapshot.sources =
                vec![StateSourceCoverage::collected(culprit_core::source_id::WAITS.into(), snapshot.records)];
            let rows = expected
                .keys()
                .map(|&name| {
                    TelemetryRecord::WaitCounter(WaitCounterObservation {
                        source: culprit_core::source_id::WAITS.into(),
                        scope: MeasurementScope::Database,
                        wait_type: name.into(),
                        mechanism: culprit_core::native_spec(
                            culprit_portable_roster::builtin_roster()
                                .require(&culprit_core::engine_ids::MSSQL)
                                .unwrap(),
                        )
                        .native_wait_mechanism(name),
                        reset: ResetMarker::Generation("shared-generation".into()),
                        wait_time_ms: total_ms.into(),
                        waiting_tasks_count: "2".into(),
                        signal_wait_time_ms: "1".into(),
                        max_wait_time_ms: "8".into(),
                    })
                })
                .collect();
            captures.push(read_capture(source, rows, sequence, &[EvidenceFamily::WaitCounterSamples]).await);
        }
        let telemetry =
            project(&captures.iter().collect::<Vec<_>>(), &culprit_portable_roster::builtin_roster(), &|| Ok(()))
                .unwrap()
                .unwrap();
        let [interval] = telemetry.wait_intervals.as_slice() else { panic!("expected one wait interval") };
        assert_eq!(interval.waits.len(), expected.len());
        let actual: BTreeMap<_, _> = interval
            .waits
            .iter()
            .map(|wait| {
                assert_eq!(wait.wait_ms, 5.0);
                (wait.wait_type.as_deref().unwrap(), wait.category.as_str())
            })
            .collect();
        assert_eq!(actual, expected);
    }

    #[tokio::test]
    async fn operational_window_telemetry_projects_storage_clerks_grants_spills_and_jobs() {
        let (storage_src, storage_rows) = test_support::storage_evidence(test_support::StorageCase::FileCensus);
        let storage_cap = read_capture(storage_src, storage_rows, 970_001, &[EvidenceFamily::OperationalSamples]).await;

        let (clerk_src, clerk_rows) =
            test_support::instance_memory_clerk_evidence(test_support::MemoryClerkCase::Exact);
        let clerk_cap = read_capture(clerk_src, clerk_rows, 970_002, &[EvidenceFamily::OperationalSamples]).await;

        let (grant_src, grant_rows) = test_support::request_memory_evidence_cases().remove(0);
        let grant_cap = read_capture(grant_src, grant_rows, 970_003, &[EvidenceFamily::OperationalSamples]).await;

        let spill_case = test_support::completed_spill_evidence_cases()
            .into_iter()
            .find(|c| c.name == "recorded_spills")
            .expect("recorded_spills fixture");
        let spill_cap =
            read_capture(spill_case.runtime.0, spill_case.runtime.1, 970_004, &[EvidenceFamily::OperationalSamples])
                .await;
        let defs = spill_case.definitions.expect("definitions fixture");
        let defs_cap = read_capture(defs.0, defs.1, 970_005, &[EvidenceFamily::ObjectDefinitions]).await;

        let (jobs_src, jobs_rows) = test_support::jobs_evidence_cases().remove(0);
        let jobs_cap = read_capture(jobs_src, jobs_rows, 970_006, &[EvidenceFamily::OperationalSamples]).await;

        let refs = [&storage_cap, &clerk_cap, &grant_cap, &spill_cap, &defs_cap, &jobs_cap];
        let projected = project(&refs, &culprit_portable_roster::builtin_roster(), &|| Ok(()))
            .expect("projection ok")
            .expect("non-empty telemetry");

        assert_eq!(projected.storage.len(), 1);
        assert!(projected.storage[0].report.file_summary.is_some());
        assert_eq!(projected.memory_clerks.len(), 1);
        assert!(!projected.memory_clerks[0].report.entries.is_empty());
        assert_eq!(projected.memory_grants.len(), 1);
        assert_eq!(projected.memory_grants[0].kind, WindowMemoryGrantKind::RequestGrants);
        assert_eq!(projected.spills.len(), 1);
        assert!(!projected.spills[0].report.entries.is_empty());
        assert_eq!(projected.jobs.len(), 1);
    }
}
