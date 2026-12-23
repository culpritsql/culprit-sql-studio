//! A saved signal has to meet the same native scope requirements as the original capture.
use super::{
    DiagnosticEpisode, DiagnosticPopulation, DiagnosticScope, DiagnosticSignal, NativeRecordIdentity, SnapshotDataset,
    TelemetryStream, reference,
};
use crate::telemetry::{
    CollectionDescription, DiagnosticInputQualification, DiagnosticOriginalCondition, DiagnosticSourceKind,
    ProviderIncident, SourceObservation, StateSnapshotDescription, TelemetryCollection,
    diagnostic_original_input_qualification, diagnostic_original_source_kind,
};
use culprit_clickhouse_knowledge::{
    evidence::{CLICKHOUSE_NODE_SOURCE, CLICKHOUSE_OPERATIONAL_SOURCE, ClickHouseIncident},
    health::original::ClickHouseOriginalCondition,
};
use culprit_model::{
    EngineId, MeasurementScope, NativeIdentity, SharedResourceIdentity, SharedResourceKind, identity::DatabaseIdentity,
};
use culprit_mssql::diagnostic_incident::MssqlDiagnosticIncident;
use culprit_mssql::diagnostic_signal::original::MssqlOriginalCondition;
use culprit_mysql_knowledge::{diagnostic_incident::MysqlDiagnosticIncident, incidents::MysqlChannelFailure};
use culprit_portable_roster::engine_ids::{CLICKHOUSE, MSSQL, MYSQL};
use culprit_postgres_knowledge::{
    diagnostic_incident::PostgresDiagnosticIncident, replication::slot::PostgresSlotLoss,
};
use culprit_protocol::{
    DiagnosticAnalysisStatus, DiagnosticInputIneligibility, SourcePartition, TelemetryRange, batch_id,
    collector_fleet::DiagnosticAnalysisIssue,
};

fn database_queue(
    owner: EngineId,
    measurement: MeasurementScope,
    partition: SourcePartition,
) -> culprit_model::Result<DiagnosticEpisode> {
    let source = culprit_mssql::source_read::WORKER_QUEUE_SOURCE;
    let scope = DiagnosticScope {
        target: DatabaseIdentity::server(owner, "db", "fixture.invalid", 1433, None).into(),
        source: source.into(),
        native_epoch: partition.native_epoch().map(str::to_owned),
        partition,
        population: DiagnosticPopulation::Source {
            source: DiagnosticSourceKind::WorkerQueues,
            range: TelemetryRange::Current,
        },
        measurement_scope: measurement,
    };
    let mut point = reference("queue");
    point.source_scope_id = scope.receipt_scope_id()?;
    point.stream = TelemetryStream::OperationalSamples;
    point.batch_id = batch_id("queue", point.stream).unwrap();
    point.native_key = NativeRecordIdentity::Operational { source: source.into(), key: "scheduler-1".into() };
    DiagnosticEpisode::start(
        scope,
        DiagnosticSignal::OriginalObservation {
            condition: DiagnosticOriginalCondition::Mssql(MssqlOriginalCondition::WorkerQueue),
            native_key: point.native_key.clone(),
        },
        culprit_model::UtcInstant::parse("2026-11-14T08:00:00Z").unwrap(),
        point,
    )
}

fn local(owner: EngineId, kind: SharedResourceKind) -> SourcePartition {
    SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: owner,
            kind,
            namespace: NativeIdentity::new("deployment"),
            native: NativeIdentity::new("member"),
        }),
        epoch: Some("startup".into()),
    }
}

fn operational_input(
    database: DatabaseIdentity,
    partition: SourcePartition,
    source: &str,
    measured: &str,
) -> CollectionDescription {
    CollectionDescription {
        target: database.into(),
        partition,
        source: source.into(),
        continuity: culprit_model::SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: "2026-11-10T12:00:00Z".into(),
            observed_until: "2026-11-10T12:00:01Z".into(),
            records: 1,
            sources: vec![culprit_model::StateSourceCoverage::collected(measured.into(), 1)],
        }),
    }
}

#[test]
fn a_database_original_needs_its_clickhouse_node_on_capture_and_replay() {
    let database = |node| DatabaseIdentity {
        incarnation: Some("dc394046-b438-420d-bf2d-dece80b81270".into()),
        ..DatabaseIdentity::server(CLICKHOUSE, "events", "db.example", 8123, node)
    };
    let mut source = operational_input(
        database(Some("node-a".into())),
        SourcePartition::Target,
        CLICKHOUSE_OPERATIONAL_SOURCE,
        "system.part_log",
    );
    let condition = DiagnosticOriginalCondition::ClickHouse(ClickHouseOriginalCondition {
        incident: ClickHouseIncident::PartsLimit,
        subject: Some("a".repeat(64)),
    });
    assert_eq!(diagnostic_original_source_kind(&source), Some(DiagnosticSourceKind::ClickHouseOperational));
    let mut scope = source.diagnostic_scope().unwrap();
    assert_eq!(scope.measurement_scope, MeasurementScope::Database);
    assert!(condition.fits_original_scope(&scope));

    source.target = database(None).into();
    scope.target = source.target.clone();
    assert_eq!(
        diagnostic_original_input_qualification(Some(&source)),
        DiagnosticInputQualification::Ineligible { reason: DiagnosticInputIneligibility::DatabaseReadOwnerUnavailable }
    );
    assert!(!condition.fits_original_scope(&scope));
}

#[test]
fn an_exact_worker_member_cannot_claim_another_engines_operational_source_on_capture_or_replay() {
    let mut source = operational_input(
        DatabaseIdentity::server(MSSQL, "db", "fixture.invalid", 1433, None),
        local(MSSQL, SharedResourceKind::Instance),
        "operational-state",
        culprit_mssql::source_read::WORKER_QUEUE_SOURCE,
    );
    let condition = DiagnosticOriginalCondition::Mssql(MssqlOriginalCondition::WorkerQueue);
    assert_eq!(diagnostic_original_source_kind(&source), Some(DiagnosticSourceKind::WorkerQueues));
    let mut scope = source.diagnostic_scope().unwrap();
    assert_eq!(scope.measurement_scope, MeasurementScope::Server);
    assert!(condition.fits_original_scope(&scope));
    for foreign in [CLICKHOUSE_OPERATIONAL_SOURCE, CLICKHOUSE_NODE_SOURCE] {
        source.source = foreign.into();
        scope.source = foreign.into();
        assert_eq!(
            diagnostic_original_input_qualification(Some(&source)),
            DiagnosticInputQualification::Ineligible { reason: DiagnosticInputIneligibility::UnsupportedSource }
        );
        assert!(source.diagnostic_scope().is_err());
        assert!(!condition.fits_original_scope(&scope));
    }
}

#[test]
fn every_sql_server_original_preserves_its_flat_record_and_requires_the_observed_owner() {
    for original in [
        r#"{"kind":"mssql-out-of-memory"}"#,
        r#"{"kind":"mssql-worker-queue"}"#,
        r#"{"kind":"mssql-extended-event"}"#,
        r#"{"kind":"mssql-cleanup-boundary","session":{"id":"55","generation":"session-1"},"transaction":{"id":"117","generation":"transaction-1"}}"#,
        concat!(
            r#"{"kind":"mssql-temporary-space","request":{"session":{"id":"55","generation":"session-1"},"#,
            r#""request":{"id":"0","generation":"request-1"},"transaction":null},"statement_identity":{"id":"stmt","qualifiers":{}}}"#,
        ),
        concat!(
            r#"{"kind":"mssql-query-history","execution_type":4,"query":{"id":"101","qualifiers":{"context_settings_id":"12","#,
            r#""initial_compile_at":"2020-01-01T00:00:00Z","object_id":"0","query_hash":"1234567890abcdef"}},"#,
            r#""plan":{"id":"53","qualifiers":{"initial_compile_at":"2020-01-01T00:00:00Z"}},"#,
            r#""cohort":{"id":"query-store-execution-population","qualifiers":{"execution_type":"4"}}}"#,
        ),
    ] {
        let condition: DiagnosticOriginalCondition = serde_json::from_str(original).unwrap();
        assert_eq!(serde_json::to_string(&condition).unwrap(), original);
        culprit_model::OwnerVisitor::walk(&condition, &mut |id| id == &MSSQL).unwrap();
        assert!(culprit_model::OwnerVisitor::walk(&condition, &mut |id| id == &MYSQL).is_err());
    }
    for invalid in [
        r#"{"kind":"mssql","data":{"kind":"mssql-worker-queue"}}"#,
        r#"{"kind":"mssql-work-queue"}"#,
        r#"{"kind":"mssql-cleanup-boundary","session":{"id":"55","generation":"session-1"}}"#,
        r#"{"kind":"mssql-cleanup-boundary","session":{"id":"55","generation":"1"},"transaction":{"id":"117","generation":"1"},"unverified":true}"#,
    ] {
        assert!(serde_json::from_str::<DiagnosticOriginalCondition>(invalid).is_err());
    }
}

#[test]
fn a_saved_worker_queue_needs_the_native_owner_and_server_measurement() {
    use MeasurementScope::{Database, Server};
    use SharedResourceKind::{Instance, Node};
    for kind in [Instance, Node] {
        let partition = local(MSSQL, kind);
        database_queue(MSSQL, Server, partition.clone()).unwrap();
        assert!(database_queue(MSSQL, Database, partition).is_err());
    }
    assert!(database_queue(MYSQL, Server, local(MYSQL, Instance)).is_err());
}

#[test]
fn a_saved_worker_queue_cannot_replace_the_qualified_member_with_a_database_route() {
    let mut unqualified = local(MSSQL, SharedResourceKind::Instance);
    let SourcePartition::InstanceLocal { epoch, .. } = &mut unqualified else { unreachable!() };
    *epoch = None;
    for partition in [
        SourcePartition::Target,
        SourcePartition::InstanceLocal { member: None, epoch: Some("startup".into()) },
        unqualified,
    ] {
        assert!(database_queue(MSSQL, MeasurementScope::Server, partition).is_err());
    }
}

#[test]
fn a_recorded_event_is_finished_without_a_missing_answer() {
    let saved = database_queue(MSSQL, MeasurementScope::Server, local(MSSQL, SharedResourceKind::Instance)).unwrap();
    assert_eq!(saved.analysis, DiagnosticAnalysisStatus::Pending);
    let settled = saved.finish_original_observation_planning().unwrap();
    assert_eq!((settled.analysis, settled.issue.clone()), (DiagnosticAnalysisStatus::Recorded, None));
    assert_eq!(settled.finish_original_observation_planning().unwrap(), settled);

    let mut contradicted = settled;
    contradicted.issue = Some(DiagnosticAnalysisIssue::Unsupported);
    assert!(!contradicted.is_valid(), "a finished event can't also name something it lacks");
}

#[test]
fn only_an_incident_that_should_carry_a_report_is_unresolved_without_one() {
    let recorded = (DiagnosticAnalysisStatus::Recorded, None);
    for condition in [
        DiagnosticOriginalCondition::Mssql(MssqlOriginalCondition::WorkerQueue),
        DiagnosticOriginalCondition::MysqlError,
        DiagnosticOriginalCondition::PostgresFailure,
        DiagnosticOriginalCondition::DeadlockEvent,
    ] {
        for reported in [false, true] {
            assert_eq!(condition.settled_analysis(reported), recorded, "{condition:?}");
        }
    }
    let provider = DiagnosticOriginalCondition::Provider {
        incident: ProviderIncident::Mssql(MssqlDiagnosticIncident::AgentJobFailed {
            job: "aa100000-0000-0000-0000-000000000001".into(),
            run: "431".into(),
        }),
    };
    assert_eq!(provider.settled_analysis(true), (DiagnosticAnalysisStatus::Analyzed, None));
    assert_eq!(
        provider.settled_analysis(false),
        (DiagnosticAnalysisStatus::Unresolved, Some(DiagnosticAnalysisIssue::Unsupported))
    );
}

#[test]
fn a_digest_only_schedule_is_eligible_for_original_diagnostics() {
    let supports = |dataset| DiagnosticSourceKind::supports_collection(TelemetryCollection::Snapshot(dataset));
    assert!(supports(SnapshotDataset::StatementCounters));
    assert!(!supports(SnapshotDataset::StatementDefinitions));
}

fn accepts_native_row(incident: ProviderIncident, native_key: NativeRecordIdentity) -> bool {
    DiagnosticSignal::OriginalObservation { condition: DiagnosticOriginalCondition::Provider { incident }, native_key }
        .is_valid()
}

#[test]
fn a_job_failure_cannot_borrow_a_different_run_from_the_same_history() {
    let run_matches = |run: &str, row: &str| {
        accepts_native_row(
            ProviderIncident::Mssql(MssqlDiagnosticIncident::AgentJobFailed {
                job: "aa100000-0000-0000-0000-000000000001".into(),
                run: run.into(),
            }),
            NativeRecordIdentity::Operational {
                source: culprit_mssql::agent_jobs::HISTORY.into(),
                key: culprit_model::plan::digest(row.as_bytes()),
            },
        )
    };
    assert!(run_matches("431", "431"));
    assert!(!run_matches("431", "441"));
    assert!(!run_matches("2147483648", "2147483648"));
}

#[test]
fn a_lost_replication_slot_cannot_borrow_the_receipt_of_a_different_slot() {
    let source = culprit_postgres_knowledge::replication::slot_source();
    let matches = |name| {
        accepts_native_row(
            ProviderIncident::Postgres(PostgresDiagnosticIncident::SlotLost(PostgresSlotLoss {
                slot: "ledger".into(),
                reason: None,
                backend_start: None,
            })),
            NativeRecordIdentity::Replication {
                source: source.into(),
                key: NativeIdentity::new(source).qualified("native_id", name).key().unwrap(),
            },
        )
    };
    assert!(matches("ledger"));
    assert!(!matches("archive"));
}

#[test]
fn a_stopped_default_channel_cannot_borrow_another_replication_channel_receipt() {
    let matches = |name: &str| {
        accepts_native_row(
            ProviderIncident::Mysql(MysqlDiagnosticIncident::ChannelStopped(MysqlChannelFailure {
                channel: String::new(),
                receiver: Some(1236),
                applier: None,
            })),
            NativeRecordIdentity::Replication {
                source: culprit_mysql_knowledge::replication_trends::CHANNEL_SOURCE.into(),
                key: NativeIdentity::new(serde_json::to_string(name).unwrap()).key().unwrap(),
            },
        )
    };
    assert!(matches(""));
    assert!(!matches("eu-west"));
}

#[test]
fn suspended_movement_requires_its_exact_group_database_and_replica() {
    let group = "aa100000-0000-0000-0000-000000000001";
    let database = "bb200000-0000-0000-0000-000000000002";
    let replica = "cc300000-0000-0000-0000-000000000003";
    let matches = |a, b, c| {
        accepts_native_row(
            ProviderIncident::Mssql(MssqlDiagnosticIncident::MovementSuspended {
                group: group.into(),
                database: database.into(),
                replica: replica.into(),
                reason: None,
            }),
            NativeRecordIdentity::Replication {
                source: culprit_mssql::replication::samples::AVAILABILITY_STATE_SOURCE.into(),
                key: format!("ag:{a}:{b}:{c}"),
            },
        )
    };
    assert!(matches(group, database, replica));
    assert!(!matches(database, database, replica));
    assert!(!matches(group, group, replica));
    assert!(!matches(group, database, database));
}

#[test]
fn saved_incident_families_dispatch_to_one_native_owner_without_changing_their_wire_keys() {
    use crate::telemetry::ProviderIncidentSource;
    let mut families = Vec::new();
    for tag in [
        "postgres-database",
        "postgres-sequences",
        "postgres-cleanup",
        "postgres-archiver",
        "postgres-slots",
        "timescale-jobs",
        "mysql-allocators",
        "mysql-channels",
        "mysql-digests",
        "mysql-operational",
        "maria-thread-pool",
        "galera-component",
        "group-membership",
        "availability-groups",
        "agent-jobs",
        "ysql-operational",
    ] {
        let wire = serde_json::json!(tag);
        let family: ProviderIncidentSource = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(serde_json::to_value(family).unwrap(), wire);
        assert!(!families.contains(&family));
        families.push(family);
    }
    assert!(serde_json::from_value::<ProviderIncidentSource>(serde_json::json!("unregistered")).is_err());
}

#[test]
fn native_incidents_cannot_borrow_a_different_familys_fields() {
    for value in [
        serde_json::json!({"kind":"checksum-failure","at":"2026-03-05T00:00:00Z"}),
        serde_json::json!({"kind":"slot-lost","slot":"ledger","reason":"wal_removed"}),
        serde_json::json!({"kind":"channel-stopped","channel":"","receiver":1236,"applier":null}),
        serde_json::json!({"kind":"movement-suspended","group":"g","database":"d","replica":"r","reason":null}),
        serde_json::json!({"kind":"agent-job-failed","job":"aa100000-0000-0000-0000-000000000001","run":"431"}),
        serde_json::json!({"kind":"tserver-memory-limit","node":"yb-1"}),
        serde_json::json!({"kind":"thread-pool-group-stalled","group":1}),
    ] {
        let incident: ProviderIncident = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(&incident).unwrap(), value);
        let mut mixed = value;
        mixed["wal"] = serde_json::json!("another family");
        assert!(serde_json::from_value::<ProviderIncident>(mixed).is_err());
    }
}
