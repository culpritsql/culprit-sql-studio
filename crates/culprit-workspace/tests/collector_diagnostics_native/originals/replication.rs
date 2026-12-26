use super::*;
use culprit_model::DatabaseIdentity;
use culprit_model::EngineId;
use culprit_model::MeasurementScope;
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
    plan::digest,
    replication::NativeReplicationSample,
    time::SourceContinuity,
};
use culprit_mssql::replication::samples::{AvailabilityReplicaSample, MssqlReplicaDatabaseProgress};
use culprit_portable_roster::engine_ids;
use culprit_protocol::replication_pressure::{ReplicationSource, replication_scope_complete};
use culprit_protocol::{
    CollectionTarget, DiagnosticLifecycle, NativeReadContext, SourcePartition, collector_fleet::ActivityPolicy,
};

fn source(engine: EngineId, input: &str, physical: &str, second: u32, rows: u32) -> CollectionDescription {
    let member = SharedResourceIdentity {
        engine: engine.clone(),
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("database-instance"),
        native: NativeIdentity::new("original-member"),
    };
    let partition = SourcePartition::InstanceLocal { member: Some(member), epoch: Some("native-start".into()) };
    let target =
        CollectionTarget::Database(DatabaseIdentity::server(engine.clone(), "shop", "route.invalid", 1234, None));
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Replication,
        observed_from: format!("2020-01-01T12:00:{second:02}Z"),
        observed_until: format!("2020-01-01T12:00:{:02}Z", second + 1),
        records: rows,
        sources: vec![StateSourceCoverage::collected(physical.into(), rows)],
    };
    let execution = NativeReadContext {
        target: target.clone(),
        partition: partition.clone(),
        database_writable: Some(true),
        observed_from: snapshot.observed_from.clone(),
        observed_until: snapshot.observed_until.clone(),
    };
    let observation = if engine == engine_ids::MSSQL {
        SourceObservation::plain_snapshot(snapshot)
    } else {
        SourceObservation::snapshot_acquisition(snapshot, execution, None)
    };
    CollectionDescription {
        target,
        partition,
        source: input.into(),
        continuity: SourceContinuity::Unverified,
        observation,
    }
}

fn channel(name: &str, applier: &str, error: u64) -> TelemetryRecord {
    let sample = NativeCounterSet {
        identity: NativeIdentity::new(serde_json::to_string(name).unwrap()),
        scope: MeasurementScope::Server,
        counters: vec![NativeCounterSample::gauge(
            "sql-error-code",
            error,
            CounterUnit::Count,
            MeasurementScope::Server,
            "replication-channels",
            "last_sql_errno",
        )],
        properties: [
            ("channel".into(), name.into()),
            ("io_running".into(), "Yes".into()),
            ("sql_running".into(), applier.into()),
        ]
        .into(),
        ratios: vec![],
        ratio_gaps: vec![],
    };
    TelemetryRecord::Replication(ReplicationObservation {
        source: "replication-channels".into(),
        fact: ReplicationFact::Native(Box::new(NativeReplicationSample::new(sample).unwrap())),
    })
}

#[test]
fn channel_incident_requires_positive_failure_and_positive_recovery_on_the_same_channel() {
    let input = |at, rows| source(engine_ids::MYSQL, "mysql-replication-channels", "replication-channels", at, rows);
    let failure = [channel("", "No", 1062)];
    let opened = observe(&input(0, 1), &failure, None, "channel-failure");
    let failed = &opened.revisions[0].episode;
    assert!(failed.original_observation_matches(&input(0, 1), &failure[0]));
    assert_eq!(failed.lifecycle, DiagnosticLifecycle::Active);
    for (source, rows) in [(input(2, 0), vec![]), (input(2, 1), vec![channel("other", "Yes", 1062)])] {
        let gap = observe(&source, &rows, Some(&opened.checkpoint), "missing-channel");
        assert!(gap.checkpoint.episodes[0].recovery.is_none());
        assert_eq!(gap.checkpoint.episodes[0].lifecycle, DiagnosticLifecycle::Uncertain);
    }
    let restored = observe(&input(4, 1), &[channel("", "Yes", 1062)], Some(&opened.checkpoint), "running-channel");
    assert_eq!(restored.revisions[0].episode.id, failed.id);
    assert_eq!(restored.revisions[0].episode.lifecycle, DiagnosticLifecycle::Resolved);
    assert!(restored.revisions[0].episode.recovery.is_some());
    for row in [channel("", "Yes", 1062), channel("", "No", 0), channel("", "Connecting", 1062)] {
        assert!(observe(&input(2, 1), &[row], None, "quiet-channel").revisions.is_empty());
    }
    let mut generic = input(0, 1);
    generic.partition = SourcePartition::Target;
    generic.observation = SourceObservation::plain_snapshot(generic.observation.snapshot().unwrap().clone());
    assert!(DiagnosticOriginalCondition::from_record(&generic, &failure[0]).is_none());
}

#[test]
fn slot_loss_requires_the_observed_slot_and_wal_verdict() {
    let header = source(engine_ids::POSTGRES, "postgres-replication", "pg_replication_slots", 0, 1);
    for (status, observed_at, expected) in [
        ("lost", "2020-01-01T12:00:00.1Z", true),
        ("unreserved", "2020-01-01T12:00:00.1Z", false),
        ("lost", "2020-01-01T12:00:10Z", false),
    ] {
        let slot = "analytics_stream";
        let sample = NativeCounterSet {
            identity: NativeIdentity::new("pg_replication_slots").qualified("native_id", slot),
            scope: MeasurementScope::Server,
            counters: vec![],
            ratios: vec![],
            ratio_gaps: vec![],
            properties: [
                ("kind", "slot"),
                ("slot_name", slot),
                ("name", slot),
                ("observed_at", observed_at),
                ("wal_status", status),
            ]
            .map(|(k, v)| (k.into(), v.into()))
            .into(),
        };
        let mut point = NativeReplicationSample::new(sample).unwrap();
        point.slot_name = Some(slot.into());
        let row = TelemetryRecord::Replication(ReplicationObservation {
            source: "pg_replication_slots".into(),
            fact: ReplicationFact::Native(Box::new(point)),
        });
        assert_eq!(
            !observe(&header, &[row], None, "slot-capture").revisions.is_empty(),
            expected,
            "{status} at {observed_at}"
        );
    }
}

#[test]
fn availability_group_requires_a_local_database_replica_with_suspended_movement() {
    let header = source(engine_ids::MSSQL, "replication-state", "availability-group-state", 0, 1);
    for (local, suspended, expected) in
        [(true, Some(true), true), (false, Some(true), false), (true, None, false), (true, Some(false), false)]
    {
        let point = AvailabilityReplicaSample {
            group_id: "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb".into(),
            replica_id: "aaaaaaaa-1111-2222-3333-cccccccccccc".into(),
            group_database_id: "aaaaaaaa-1111-2222-3333-dddddddddddd".into(),
            is_local: Some(local),
            progress: MssqlReplicaDatabaseProgress { is_suspended: suspended, ..Default::default() },
            ..Default::default()
        };
        let row = TelemetryRecord::Replication(ReplicationObservation {
            source: "availability-group-state".into(),
            fact: ReplicationFact::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::AvailabilityGroup(Box::new(point)),
            )),
        });
        assert_eq!(!observe(&header, &[row], None, "ag-movement").revisions.is_empty(), expected);
    }
}

type Captured = (CollectionDescription, Vec<TelemetryRecord>);

pub(super) fn channel_lifecycle() -> (Captured, Option<Captured>) {
    let frame = |second, status| {
        (
            source(engine_ids::MYSQL, "mysql-replication-channels", "replication-channels", second, 1),
            vec![channel("", status, 1062)],
        )
    };
    let failed = frame(0, "No");
    let running = frame(2, "Yes");
    (failed, Some(running))
}

pub(super) fn archiver_event() -> (Captured, Option<Captured>) {
    (postgres_failure(false, 1, "2020-01-01T11:58:00Z"), None)
}

fn postgres_failure(database: bool, count: u64, at: &str) -> Captured {
    let (relation, counter, timestamp, collector, scope) = if database {
        (
            "pg_stat_database",
            "checksum_failures",
            "checksum_last_failure",
            "postgres-operational-state",
            MeasurementScope::Database,
        )
    } else {
        ("pg_stat_archiver", "failed_count", "last_failed_time", "postgres-instance-state", MeasurementScope::Server)
    };
    let mut header = source(engine_ids::POSTGRES, collector, relation, 0, 1);
    let snapshot = header.observation.snapshot().unwrap().clone();
    header.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Operational,
        ..snapshot
    });
    if database {
        header.partition = SourcePartition::Target;
    } else {
        let SourcePartition::InstanceLocal { member: Some(member), .. } = &header.partition else { panic!() };
        header.target = CollectionTarget::Shared(member.clone());
    }
    let mut total = NativeCounterSample::gauge(counter, count, CounterUnit::Count, scope, relation, counter);
    total.nature = CounterNature::Cumulative;
    let mut identity = NativeIdentity::new(relation).qualified("postmaster_started_at", "2020-01-01T00:00:00Z");
    let mut properties = std::collections::BTreeMap::from([(timestamp.into(), at.into())]);
    if database {
        identity = identity.qualified("dbid", "16384");
        properties.insert("datname".into(), "shop".into());
    } else {
        properties.insert("last_failed_wal".into(), "000000010000000000000034".into());
    }
    let point =
        NativeCounterSet { identity, scope, counters: vec![total], ratios: vec![], ratio_gaps: vec![], properties };
    let row = TelemetryRecord::Operational(culprit_core::Observation::from_counters(relation, point).unwrap());
    (header, vec![row])
}

#[test]
fn dated_postgres_integrity_and_archive_failures_require_consistent_counters_and_native_clocks() {
    for database in [true, false] {
        for (count, at, expected) in [
            (1, "2020-01-01T11:58:00Z", true),
            (0, "2020-01-01T11:58:00Z", false),
            (2, "2020-01-02T11:58:00Z", false),
            (2, "2019-12-30T11:58:00Z", false),
        ] {
            let (source, rows) = postgres_failure(database, count, at);
            assert_eq!(!observe(&source, &rows, None, "postgres-failure").revisions.is_empty(), expected);
        }
    }
}

fn delayed_channel(second: u32, lag: u64, upstream: &str) -> Frame {
    let mut record = channel("orders", "Yes", 0);
    let TelemetryRecord::Replication(row) = &mut record else { unreachable!() };
    let ReplicationFact::Native(point) = &mut row.fact else { unreachable!() };
    let mut data = point.measurements.clone();
    data.properties.insert("source_host".into(), upstream.into());
    for (key, name, value, unit) in [
        ("configured-delay", "sql_delay", 0, CounterUnit::Seconds),
        ("source-port", "source_port", 3306, CounterUnit::Count),
        ("source-server-id", "source_server_id", 13, CounterUnit::Count),
        ("lag-seconds", "seconds_behind_source", lag, CounterUnit::Seconds),
    ] {
        data.counters.push(NativeCounterSample::gauge(
            key,
            value,
            unit,
            MeasurementScope::Server,
            "replication-channels",
            name,
        ));
    }
    **point = NativeReplicationSample::new(data).unwrap();
    Frame {
        source: source(engine_ids::MYSQL, "mysql-replication-channels", "replication-channels", second, 1),
        records: vec![record],
    }
}

#[test]
fn a_channel_measurement_requires_both_its_engine_and_its_declared_acquisition() {
    let frame = delayed_channel(1, 120, "upstream");
    let row = &frame.records[0];
    assert_eq!(frame.source.replication_samples(row).len(), 1);
    let foreign = source(engine_ids::POSTGRES, "mysql-replication-channels", "replication-channels", 1, 1);
    let unrelated = source(engine_ids::MYSQL, "unrelated-acquisition", "replication-channels", 1, 1);
    for acquisition in [foreign, unrelated] {
        assert!(acquisition.replication_samples(row).is_empty());
    }
}

#[tokio::test]
async fn sustained_channel_lag_survives_delayed_analysis_and_replays_positive_recovery() {
    use culprit_native_collector::collector::delivery::{
        object_store::{ObjectRecoveryStore, files::FileObjects},
        recovery::RecoveryStore,
    };
    let directory = tempfile::tempdir().unwrap();
    let contract =
        Contract::new("pipeline".into(), "shard".into(), "file:replication-pressure".into(), digest(b"schema"))
            .unwrap();
    let store = ObjectRecoveryStore::create(FileObjects::at(&directory.path().join("recovery")), contract.clone())
        .await
        .unwrap();
    let owner = store.acquire().await.unwrap();
    let mut harness = Harness::with_recovery_store(Some(store.id())).await;
    harness.outbox.begin_remote_epoch(&owner, 0).await.unwrap();

    // Seal the whole backlog before diagnostics starts. Later captures must not evict a queued input's prerequisites.
    let mut captures = Vec::new();
    for (second, lag, upstream) in [
        (0, 5, "primary"),
        (2, 40, "primary"),
        (4, 40, "primary"),
        (6, 42, "primary"),
        (8, 0, "other"),
        (10, 20, "primary"),
        (12, 4, "primary"),
    ] {
        let capture = harness.capture(delayed_channel(second, lag, upstream)).await;
        super::super::recovery::archive_capture(&harness.outbox, &store, &owner, &contract, &capture).await;
        captures.push(capture);
    }
    let mut incident = None;
    for (index, capture) in captures.iter().enumerate() {
        let input = harness.outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
        assert_eq!(input.parent.capture, *capture);
        assert!(input.source.replication_trend_context().is_some(), "missing native read owner at {index}");
        assert!(replication_scope_complete(&input.source), "incomplete channel at {index}");
        assert_eq!(
            input.source.replication_samples(&input.rows[0].row.record).len(),
            1,
            "missing channel measurement at {index}"
        );
        assert_eq!(replication_predecessor_count(&input), index.min(2), "missing pinned measurements at {index}");
        if index == 6 {
            let result = analyze(&input, &ActivityPolicy::default(), "2020-01-01T12:01:00Z").unwrap();
            let [revision] = result.revisions.as_slice() else { panic!("expected one recovery") };
            let Some(DiagnosticRecoveryProof::ReplicationGaugeReturned { point, observed_at, .. }) =
                &revision.episode.recovery
            else {
                panic!("missing recovery receipt")
            };
            assert_eq!((point.value.get(), &point.reference.capture), (4, capture));
            assert_eq!(observed_at.as_str(), "2020-01-01T12:00:13Z");
            assert!(revision.inputs.contains(&point.reference));
            assert_eq!(revision.episode.lifecycle, DiagnosticLifecycle::Resolved);
            assert!(revision.is_valid());
            assert_eq!(revision.inputs.first(), Some(&revision.episode.latest));
            let mut premature = revision.episode.clone();
            let Some(DiagnosticRecoveryProof::ReplicationGaugeReturned { observed_at, .. }) = &mut premature.recovery
            else {
                unreachable!()
            };
            *observed_at = culprit_model::UtcInstant::parse("2019-12-31T23:59:59Z").unwrap();
            assert!(!premature.is_valid(), "a saved recovery predating the last observation is invalid");
            let trigger = revision.episode.signal.replication_pressure().unwrap();
            verify_pressure_recovery(trigger, point);
            let measurements = trigger.points().into_iter().chain([point.as_ref()]);
            for measurement in measurements {
                let mut missing = revision.clone();
                missing.inputs.retain(|input| input != &measurement.reference);
                assert_eq!(missing.inputs.len() + 1, revision.inputs.len());
                missing.id = missing.expected_id().unwrap();
                assert!(!missing.is_valid(), "each trigger and recovery measurement needs its exact receipt");
            }
        }
        assert_eq!(harness.work(1).await, 1);
        let derived = harness.outbox.status(64,None).await.unwrap().entries.into_iter()
            .find(|entry| matches!(&entry.request.selection, CollectionSelection::Diagnostics {parent,..} if parent.capture == *capture)).unwrap().capture;
        super::super::recovery::archive_capture(&harness.outbox, &store, &owner, &contract, &derived).await;
        let checkpoint = harness.checkpoint().await;
        match index {
            0 | 1 | 6 => assert!(checkpoint.episodes.is_empty(), "premature or lingering incident at {index}"),
            _ => {
                let [episode] = checkpoint.episodes.as_slice() else { panic!("expected a single incident at {index}") };
                let trigger = episode.signal.replication_pressure().unwrap();
                assert_eq!(trigger.subject, "orders");
                assert_eq!(
                    trigger.points().map(|point| &point.reference.capture),
                    [&captures[0], &captures[1], &captures[2]]
                );
                assert_eq!(
                    episode.lifecycle,
                    if index < 4 { DiagnosticLifecycle::Active } else { DiagnosticLifecycle::Uncertain }
                );
                assert_eq!(incident.get_or_insert_with(|| episode.id.clone()), &episode.id);
            }
        }
        let heads = store.diagnostic_heads(None, 10).await.unwrap();
        let restored = culprit_native_collector::collector::delivery::diagnostic_recovery::load_diagnostic_checkpoint(
            &store,
            &heads.heads[0],
        )
        .await
        .unwrap();
        assert_eq!(restored.checkpoint(), &checkpoint);
    }
    assert_eq!(harness.calls.counts(), [captures.len() as u32; 4]);
}

fn verify_pressure_recovery(
    trigger: &culprit_core::telemetry::ReplicationPressureTrigger,
    point: &culprit_protocol::replication_pressure::ReplicationPressurePoint,
) {
    use culprit_protocol::replication_pressure::ReplicationPressurePoint;
    assert!(trigger.accepts_recovery(point));
    assert!(!trigger.accepts_recovery(&trigger.baseline), "an opening capture cannot close the episode");
    let mut other = point.clone();
    other.reference.source_scope_id = "f".repeat(64);
    assert!(!trigger.accepts_recovery(&other));
    let mut elevated = point.clone();
    elevated.value = culprit_model::Counter::new(trigger.baseline.value.get() + 1);
    assert!(!trigger.accepts_recovery(&elevated), "a smaller increase is not proof of recovery");

    let mut wide = point.clone();
    wide.value = culprit_model::Counter::new(9_007_199_254_740_993);
    let mut wire = serde_json::to_value(&wide).unwrap();
    assert_eq!(wire["value"], "9007199254740993");
    assert_eq!(serde_json::from_value::<ReplicationPressurePoint>(wire.clone()).unwrap(), wide);
    for invalid in [serde_json::json!("04"), serde_json::json!("18446744073709551616"), serde_json::json!(4)] {
        wire["value"] = invalid;
        assert!(serde_json::from_value::<ReplicationPressurePoint>(wire.clone()).is_err());
    }
}

fn assert_scoped_counter_history(namespace: &str, [first, previous, current]: [CollectionDescription; 3]) {
    assert_eq!(counter_history_depth(&current), 1);
    assert_eq!(counter_history_predecessors(&current, [(0, &first), (1, &previous)]).unwrap(), [1]);
    for scope in ["first-scope", "other-scope"] {
        assert_eq!(
            counter_history_series_key(&current, scope).unwrap(),
            culprit_protocol::capture_digest(&(namespace, scope)).unwrap()
        );
    }
}

mod conflicts;
mod error_intervals;
mod group_members;
mod innodb;
mod mysql_admission;
mod pressure_providers;
mod purge_backlog;
