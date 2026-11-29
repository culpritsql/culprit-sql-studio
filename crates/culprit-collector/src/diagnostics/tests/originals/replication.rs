use super::*;
use culprit_core::{DatabaseIdentity, Engine, MeasurementScope};

fn source(engine: Engine, input: &str, physical: &str, second: u32, rows: u32) -> CollectionDescription {
    let member = SharedResourceIdentity {
        engine,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("database-instance"),
        native: NativeIdentity::new("original-member"),
    };
    let partition = SourcePartition::InstanceLocal { member: Some(member), epoch: Some("native-start".into()) };
    let target = CollectionTarget::Database(DatabaseIdentity::server(engine, "shop", "route.invalid", 1234, None));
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
    let observation = if engine == Engine::Mssql {
        SourceObservation::Snapshot(snapshot)
    } else {
        SourceObservation::SnapshotAcquisition { snapshot, execution: Box::new(execution), settings_context: None }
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
    let input = |at, rows| source(Engine::Mysql, "mysql-replication-channels", "replication-channels", at, rows);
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
    generic.observation = SourceObservation::Snapshot(generic.observation.snapshot().unwrap().clone());
    assert!(DiagnosticOriginalCondition::from_record(&generic, &failure[0]).is_none());
}

#[test]
fn slot_loss_requires_the_observed_slot_and_wal_verdict() {
    let header = source(Engine::Postgres, "postgres-replication", "pg_replication_slots", 0, 1);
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
    let header = source(Engine::Mssql, "replication-state", "availability-group-state", 0, 1);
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
            fact: ReplicationFact::AvailabilityGroup(Box::new(point)),
        });
        assert_eq!(!observe(&header, &[row], None, "ag-movement").revisions.is_empty(), expected);
    }
}

type Captured = (CollectionDescription, Vec<TelemetryRecord>);

pub(super) fn channel_lifecycle() -> (Captured, Option<Captured>) {
    let frame = |second, status| {
        (
            source(Engine::Mysql, "mysql-replication-channels", "replication-channels", second, 1),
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
    let mut header = source(Engine::Postgres, collector, relation, 0, 1);
    let snapshot = header.observation.snapshot().unwrap().clone();
    header.observation =
        SourceObservation::Snapshot(StateSnapshotDescription { dataset: SnapshotDataset::Operational, ..snapshot });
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
    let row = TelemetryRecord::Operational(OperationalObservation::from_counters(relation, point).unwrap());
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
