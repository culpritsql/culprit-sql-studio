//! A saved signal has to meet the same native scope requirements as the original capture.
use super::{
    DiagnosticEpisode, DiagnosticPopulation, DiagnosticScope, DiagnosticSignal, NativeRecordIdentity, SnapshotDataset,
    TelemetryStream, reference,
};
use crate::telemetry::{
    CollectionDescription, DiagnosticInputQualification, DiagnosticOriginalCondition, DiagnosticSourceKind,
    EngineCondition, EngineConditionSource, EngineIncident, ProviderIncident, SourceObservation,
    StateSnapshotDescription, TelemetryCollection, TelemetryRecord, diagnostic_original_input_qualification,
    diagnostic_original_source_kind,
};
use culprit_clickhouse_knowledge::own_conditions::{ClickhouseCondition, ClickhouseConditionFamily};
use culprit_clickhouse_knowledge::{
    evidence::{CLICKHOUSE_NODE_SOURCE, CLICKHOUSE_OPERATIONAL_SOURCE, ClickHouseIncident},
    health::original::ClickHouseOriginalCondition,
};
use culprit_model::{
    EngineId, MeasurementScope, NativeIdentity, SharedResourceIdentity, SharedResourceKind, UnplacedAnswer,
    coverage::HiddenStart, identity::DatabaseIdentity,
};
use culprit_mssql::agent_jobs::incidents::FailedRun;
use culprit_mssql::dataset::IncidentFamily;
use culprit_mssql::diagnostic_incident::MssqlDiagnosticIncident;
use culprit_mssql::diagnostic_signal::original::MssqlOriginalCondition;
use culprit_mssql::native_failures::extended_events::LoggedEvent;
use culprit_mssql::replication::suspended::SuspendedCopy;
use culprit_mysql_knowledge::own_conditions::MysqlOriginalCondition;
use culprit_mysql_knowledge::{
    auto_increment,
    diagnostic_incident::MysqlDiagnosticIncident,
    incidents::MysqlChannelFailure,
    thread_pool::{StalledGroup, sessions::GroupSessions},
};
use culprit_portable_roster::engine_ids::{CLICKHOUSE, MSSQL, MYSQL, POSTGRES};
use culprit_postgres_knowledge::own_conditions::PostgresOriginalCondition;
use culprit_postgres_knowledge::{
    diagnostic_incident::PostgresDiagnosticIncident,
    incident_history::{
        counter_events::{ArchiveFailure, ChecksumFailure},
        last_numbers,
    },
    replication::slot::PostgresSlotLoss,
    timescale::jobs::evidence::incidents::FailedJob,
};
use culprit_protocol::{
    DiagnosticAnalysisStatus, DiagnosticInputIneligibility, SourcePartition, TelemetryRange, batch_id,
    collector_fleet::DiagnosticAnalysisIssue,
};
use culprit_yugabyte_knowledge::evidence::{
    ended_query::{EndedProcess, TooLargeFiles},
    incidents::FullNode,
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
            source: DiagnosticSourceKind::Engine(EngineConditionSource::Mssql(IncidentFamily::WorkerQueues)),
            range: TelemetryRange::Current,
        },
        measurement_scope: measurement,
        only_writer: false,
        hidden_start: None,
    };
    queue_in(scope, source)
}

/// Tasks waited for a worker there.
fn queue_in(scope: DiagnosticScope, source: &str) -> culprit_model::Result<DiagnosticEpisode> {
    let mut point = reference("queue");
    point.source_scope_id = scope.receipt_scope_id()?;
    point.stream = TelemetryStream::OperationalSamples;
    point.batch_id = batch_id("queue", point.stream).unwrap();
    point.native_key = NativeRecordIdentity::Operational { source: source.into(), key: "scheduler-1".into() };
    DiagnosticEpisode::start(
        scope,
        DiagnosticSignal::OriginalObservation {
            condition: DiagnosticOriginalCondition::Engine(EngineCondition::Mssql(MssqlOriginalCondition::WorkerQueue)),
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

/// Azure SQL Database shows only to some logins when its server was started. The incident says which right is missing. Without
/// that, the next read would open a second one for the same trouble as soon as somebody grants the right or takes it away.
#[test]
fn a_hidden_start_stays_with_its_incident_and_the_next_read_goes_on_with_it() {
    const QUEUES: &str = culprit_mssql::source_read::WORKER_QUEUE_SOURCE;
    let answer = UnplacedAnswer::new("sqlserver_start_time", None).needs("##MS_ServerStateReader##");
    let database = DatabaseIdentity {
        incarnation: Some("logical-guid".into()),
        ..DatabaseIdentity::server(MSSQL, "db", "fixture.invalid", 1433, None)
    };
    let copy = SharedResourceIdentity {
        engine: MSSQL,
        kind: SharedResourceKind::Node,
        namespace: NativeIdentity::new("logical-guid").qualified("kind", "azure-sql-logical-database"),
        native: NativeIdentity::new("dc394046-b438-420d-bf2d-dece80b81270")
            .qualified("kind", "azure-sql-hyperscale-replica"),
    };
    let read = |epoch: Option<&str>| {
        let place = SourcePartition::InstanceLocal { member: Some(copy.clone()), epoch: epoch.map(str::to_owned) };
        let mut source = operational_input(database.clone(), place, QUEUES, QUEUES);
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("one read") };
        let hidden = HiddenStart { answer: answer.clone(), ran_since: None };
        snapshot.sources[0] = snapshot.sources[0].clone().with_hidden_start(Some(hidden));
        source.diagnostic_scope().unwrap()
    };
    let (hides, shows) = (read(None), read(Some("startup")));
    assert_eq!(hides.hidden_start.as_ref().map(|start| &start.answer), Some(&answer));
    assert_eq!(
        (shows.native_epoch.as_deref(), &shows.hidden_start),
        (Some("startup"), &None),
        "nothing is missing here"
    );

    for opened_in in [&hides, &shows] {
        let open = queue_in(opened_in.clone(), QUEUES).unwrap();
        for next in [&hides, &shows] {
            assert!(open.is_known_in(next), "from {:?} to {:?}", opened_in.native_epoch, next.native_epoch);
        }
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
    let condition = DiagnosticOriginalCondition::Engine(EngineCondition::Clickhouse(ClickhouseCondition::Recorded(
        ClickHouseOriginalCondition { incident: ClickHouseIncident::PartsLimit, subject: Some("a".repeat(64)) },
    )));
    assert_eq!(
        diagnostic_original_source_kind(&source),
        Some(DiagnosticSourceKind::Engine(EngineConditionSource::Clickhouse(ClickhouseConditionFamily::Operational)))
    );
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
    let condition = DiagnosticOriginalCondition::Engine(EngineCondition::Mssql(MssqlOriginalCondition::WorkerQueue));
    assert_eq!(
        diagnostic_original_source_kind(&source),
        Some(DiagnosticSourceKind::Engine(EngineConditionSource::Mssql(IncidentFamily::WorkerQueues)))
    );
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
    let saved = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../engines/mssql/knowledge/src/diagnostic_signal/original/saved.jsonl"
    ));
    for original in culprit_check_kit::test_support::saved_cases(saved) {
        let condition: DiagnosticOriginalCondition = serde_json::from_value(original.clone()).unwrap();
        assert_eq!(serde_json::to_value(&condition).unwrap(), original);
        culprit_model::OwnerVisitor::walk(&condition, &mut |id| id == &MSSQL).unwrap();
        assert!(culprit_model::OwnerVisitor::walk(&condition, &mut |id| id == &MYSQL).is_err());
    }
    for invalid in [
        r#"{"kind":"mssql","data":{"kind":"mssql-worker-queue"}}"#,
        r#"{"kind":"mssql-work-queue"}"#,
        r#"{"kind":"mssql-extended-event"}"#,
        r#"{"kind":"mssql-cleanup-boundary","session":{"id":"55","generation":"session-1"}}"#,
        r#"{"kind":"mssql-cleanup-boundary","session":{"id":"55","generation":"1"},"transaction":{"id":"117","generation":"1"},"unverified":true}"#,
    ] {
        assert!(serde_json::from_str::<DiagnosticOriginalCondition>(invalid).is_err());
    }
}

#[test]
fn a_failure_in_a_log_keeps_its_saved_name_and_its_engine() {
    for (saved, engine, other) in [("mysql-error", MYSQL, MSSQL), ("postgres-failure", POSTGRES, MYSQL)] {
        let original = format!(r#"{{"kind":"{saved}","error":"53200"}}"#);
        let condition: DiagnosticOriginalCondition = serde_json::from_str(&original).unwrap();
        assert_eq!(serde_json::to_string(&condition).unwrap(), original);
        culprit_model::OwnerVisitor::walk(&condition, &mut |id| *id == engine).unwrap();
        assert!(culprit_model::OwnerVisitor::walk(&condition, &mut |id| *id == other).is_err());
    }
}

#[test]
fn every_kind_of_source_keeps_its_saved_name_and_its_engine() {
    #[derive(culprit_model::EngineOwners)]
    #[engine_owners(source = Self::owner)]
    struct InSource(culprit_model::EngineId, DiagnosticSourceKind);
    impl InSource {
        fn owner(&self) -> culprit_model::EngineId {
            self.0.clone()
        }
    }

    for (saved, engine) in [
        ("native-failures", None),
        ("deadlocks", None),
        ("statement-counters", None),
        ("memory-failures", Some(MSSQL)),
        ("cleanup", Some(MSSQL)),
        ("task-space", Some(MSSQL)),
        ("worker-queues", Some(MSSQL)),
        ("click-house-operational", Some(CLICKHOUSE)),
    ] {
        let original = format!(r#""{saved}""#);
        let kind: DiagnosticSourceKind = serde_json::from_str(&original).unwrap();
        assert_eq!(serde_json::to_string(&kind).unwrap(), original);
        let mut owners = std::collections::BTreeSet::new();
        culprit_model::OwnerVisitor::walk(&kind, &mut |id| {
            owners.insert(id.clone());
            true
        })
        .unwrap();
        assert!(owners.iter().eq(engine.iter()), "{saved}: {owners:?}");
    }
    let query_history: DiagnosticSourceKind = serde_json::from_str(r#""query-history""#).unwrap();
    assert_eq!(serde_json::to_string(&query_history).unwrap(), r#""query-history""#);
    assert_eq!(
        culprit_model::OwnerVisitor::walk(&query_history, &mut |_| true),
        Err(culprit_model::OwnerWalkError::InvalidContext)
    );
    let claims = culprit_model::roster::collect_claims(&InSource(MSSQL, query_history)).unwrap();
    culprit_model::roster::admit_claims(claims, |_| Ok(())).unwrap();
    let foreign = culprit_model::roster::collect_claims(&InSource(POSTGRES, query_history)).unwrap();
    assert!(culprit_model::roster::admit_claims(foreign, |_| Ok(())).is_err());
    assert!(serde_json::from_str::<DiagnosticSourceKind>(r#""engine""#).is_err());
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
        DiagnosticOriginalCondition::Engine(EngineCondition::Mssql(MssqlOriginalCondition::WorkerQueue)),
        DiagnosticOriginalCondition::Engine(EngineCondition::Mysql(MysqlOriginalCondition::Error {
            error: "MY-010935".into(),
        })),
        DiagnosticOriginalCondition::Engine(EngineCondition::Postgres(PostgresOriginalCondition::Failure {
            error: "53200".into(),
            only_at: None,
        })),
        DiagnosticOriginalCondition::DeadlockEvent,
    ] {
        for reported in [false, true] {
            assert_eq!(condition.settled_analysis(reported), recorded, "{condition:?}");
        }
    }
    let provider =
        DiagnosticOriginalCondition::Provider {
            incident: ProviderIncident::Engine(EngineIncident::Mssql(MssqlDiagnosticIncident::AgentJobFailed(
                FailedRun { job: "aa100000-0000-0000-0000-000000000001".into(), run: "431".into(), name: None },
            ))),
        };
    assert_eq!(provider.settled_analysis(true), (DiagnosticAnalysisStatus::Analyzed, None));
    assert_eq!(
        provider.settled_analysis(false),
        (DiagnosticAnalysisStatus::Unresolved, Some(DiagnosticAnalysisIssue::Unsupported))
    );
}

/// A moment that was long over when Culprit first read of it opens no incident. That loses nothing only if something else
/// shows it, so each kind says here what does.
#[test]
fn every_kind_of_moment_says_what_shows_an_old_one_and_every_state_what_a_restart_does_to_it() {
    use culprit_model::{Digest, UtcInstant};
    use culprit_protocol::diagnostic_revision::{AfterRestart, OldMoment};
    use culprit_yugabyte_knowledge::diagnostic_incident::YugabyteDiagnosticIncident;
    use culprit_yugabyte_portable::reports::TerminationReason;

    let at = || UtcInstant::parse("2026-10-01T03:12:00Z").unwrap();
    let digest = |text: &str| Digest::sha256(text.as_bytes());
    let own = |incident| DiagnosticOriginalCondition::Provider { incident: ProviderIncident::Engine(incident) };
    let mssql = |condition| DiagnosticOriginalCondition::Engine(EngineCondition::Mssql(condition));
    let event = |error: &str, only_at: Option<&str>| {
        mssql(MssqlOriginalCondition::ExtendedEvent(LoggedEvent {
            error: error.into(),
            only_at: only_at.map(Into::into),
        }))
    };
    let failure = |only_at: Option<&str>| {
        DiagnosticOriginalCondition::Engine(EngineCondition::Postgres(PostgresOriginalCondition::Failure {
            error: "53200".into(),
            only_at: only_at.map(Into::into),
        }))
    };
    let mark = Some("2026-10-01T03:12:00.000000000Z");
    let moments = [
        ("the report about memory failures", mssql(MssqlOriginalCondition::OutOfMemory)),
        ("the report about failures in the server's log", event("701", None)),
        ("the report about failures in the server's log", event("1205", mark)),
        ("the report about failures in the server's log", failure(None)),
        ("the report about failures in the server's log", failure(mark)),
        (
            "the report about failures in the server's log",
            DiagnosticOriginalCondition::Engine(EngineCondition::Mysql(MysqlOriginalCondition::Error {
                error: "MY-010935".into(),
            })),
        ),
        (
            "the report about failures in the server's log",
            DiagnosticOriginalCondition::RepeatedFailure { error: "3024".into(), statement: Some(digest("select 1")) },
        ),
        ("the report about deadlocks", DiagnosticOriginalCondition::DeadlockEvent),
        (
            "the report about jobs",
            own(EngineIncident::Mssql(MssqlDiagnosticIncident::AgentJobFailed(FailedRun {
                job: "aa100000-0000-0000-0000-000000000001".into(),
                run: "431".into(),
                name: None,
            }))),
        ),
        (
            "the report about jobs",
            own(EngineIncident::Postgres(PostgresDiagnosticIncident::TimescaleJobFailed(FailedJob {
                job: "1001".into(),
                procedure: None,
                started_at: at(),
                finished_at: at(),
                sql_state: None,
                extension: digest("extension"),
                native_run_id: None,
            }))),
        ),
        (
            "the finding about damaged pages",
            own(EngineIncident::Postgres(PostgresDiagnosticIncident::ChecksumFailure(ChecksumFailure { at: at() }))),
        ),
        (
            "the report about queries that the server ended",
            own(EngineIncident::Yugabyte(YugabyteDiagnosticIncident::YsqlTermination(EndedProcess {
                node: "a".into(),
                reason: TerminationReason::Sigsegv,
                ended_at: at(),
            }))),
        ),
        (
            "the report about queries that the server ended",
            own(EngineIncident::Yugabyte(YugabyteDiagnosticIncident::TempFileLimit(TooLargeFiles {
                node: "a".into(),
            }))),
        ),
    ];
    for (shown_by, condition) in moments {
        let old = condition.recovery_policy().old_moment();
        assert_eq!(old, Some(OldMoment::ShownElsewhere(())), "{shown_by}: {condition:?}");
    }

    let moment = mssql(MssqlOriginalCondition::OutOfMemory).recovery_policy();
    assert_eq!(moment.after_restart(), None, "it was over before");
    let over = [
        mssql(MssqlOriginalCondition::WorkerQueue),
        own(EngineIncident::Mysql(MysqlDiagnosticIncident::ThreadPoolGroupStalled(StalledGroup {
            group: 1,
            run: None,
            running: GroupSessions::NotAsked,
        }))),
        DiagnosticOriginalCondition::Engine(EngineCondition::Clickhouse(ClickhouseCondition::Recorded(
            ClickHouseOriginalCondition { incident: ClickHouseIncident::ReadWriteLockWait, subject: None },
        ))),
    ];
    let goes_on = [
        DiagnosticOriginalCondition::Engine(EngineCondition::Clickhouse(ClickhouseCondition::Recorded(
            ClickHouseOriginalCondition { incident: ClickHouseIncident::PartsLimit, subject: Some("a".repeat(64)) },
        ))),
        own(EngineIncident::Mssql(MssqlDiagnosticIncident::MovementSuspended(SuspendedCopy {
            group: "orders".into(),
            database: "shop".into(),
            replica: "second".into(),
            reason: None,
        }))),
        own(EngineIncident::Mysql(MysqlDiagnosticIncident::AutoIncrementBoundary(auto_increment::LastNumbers {
            column: "shop.orders.id".into(),
            remaining_steps: None,
        }))),
        own(EngineIncident::Postgres(PostgresDiagnosticIncident::SlotLost(PostgresSlotLoss {
            slot: "ledger".into(),
            reason: None,
            backend_start: None,
        }))),
        own(EngineIncident::Postgres(PostgresDiagnosticIncident::SequenceBoundary(last_numbers::LastNumbers {
            sequence: "public.orders_id_seq".into(),
            remaining_steps: None,
        }))),
        own(EngineIncident::Postgres(PostgresDiagnosticIncident::ArchiveFailure(ArchiveFailure {
            at: at(),
            wal: "000000010000000000000034".into(),
        }))),
        own(EngineIncident::Yugabyte(YugabyteDiagnosticIncident::TserverMemoryLimit(FullNode {
            node: "a".into(),
            used: culprit_model::Counter::new(100),
            limit: culprit_model::Counter::new(100),
        }))),
    ];
    let over = over.map(|condition| (condition, AfterRestart::Over));
    for (condition, expected) in over.into_iter().chain(goes_on.map(|condition| (condition, AfterRestart::GoesOn))) {
        let policy = condition.recovery_policy();
        assert_eq!(policy.old_moment(), None, "what lasts can still be true: {condition:?}");
        assert_eq!(policy.after_restart(), Some(expected), "{condition:?}");
    }
}

/// A deadlock that `partition` had at 03:12, read at `observed_at`.
fn a_saved_deadlock(partition: SourcePartition, observed_at: &str) -> (CollectionDescription, TelemetryRecord) {
    use culprit_model::deadlock::{DeadlockPattern, DeadlockProcess};
    use culprit_protocol::{DeadlockEvent, EventHistoryDescription};

    let digest = |text: &str| culprit_model::plan::digest(text.as_bytes());
    let deadlock = TelemetryRecord::Deadlock(DeadlockEvent {
        position: digest("position"),
        file_id: digest("file"),
        file_offset: "0".into(),
        graph_ordinal: 0,
        at: "2026-10-01T03:12:00Z".into(),
        processes: vec![DeadlockProcess { id: "p1".into(), victim: true, ..Default::default() }],
        resources: vec![],
        pattern: DeadlockPattern::Cycle,
    });
    let source = CollectionDescription {
        target: DatabaseIdentity::server(MSSQL, "db", "fixture.invalid", 1433, None).into(),
        partition,
        source: culprit_model::coverage::sources::DEADLOCKS.into(),
        continuity: culprit_model::SourceContinuity::Unverified,
        observation: SourceObservation::event_history(EventHistoryDescription {
            from: "2026-10-01T03:00:00Z".into(),
            until: "2026-10-01T04:00:00Z".into(),
            observed_at: observed_at.into(),
            retained_from: Some("2026-10-01T03:00:00Z".into()),
            read_until: None,
            next: None,
            history_complete: true,
            unavailable_error: None,
        }),
    };
    (source, deadlock)
}

fn incident_of_a_deadlock(source: &CollectionDescription, deadlock: &TelemetryRecord) -> Option<culprit_model::Digest> {
    let mut evidence = reference("deadlock");
    evidence.stream = TelemetryStream::DeadlockEvents;
    evidence.batch_id = batch_id("deadlock", evidence.stream).unwrap();
    evidence.source_scope_id = source.diagnostic_scope().unwrap().receipt_scope_id().unwrap();
    evidence.native_key = deadlock.native_identity();
    DiagnosticEpisode::opened_by_row(source, deadlock, &evidence).unwrap()
}

/// The report about deadlocks links each of them to its incident. An old one has none, so there must be no link either.
#[test]
fn a_saved_deadlock_names_an_incident_only_if_it_was_news_when_it_was_read() {
    let incident = |observed_at: &str| {
        let (source, deadlock) = a_saved_deadlock(SourcePartition::Target, observed_at);
        incident_of_a_deadlock(&source, &deadlock)
    };
    assert!(incident("2026-10-01T04:00:00Z").is_some());
    assert!(incident("2026-10-03T03:12:00Z").is_some(), "exactly two days");
    assert_eq!(incident("2026-10-03T03:12:01Z"), None);
}

/// A deadlock says itself when it happened. So the copy that had it is enough, also if it hides when it was started. A
/// server that doesn't even say which one it is has no deadlock that anybody could find again.
#[test]
fn a_deadlock_needs_the_copy_that_had_it_and_not_its_start() {
    use culprit_protocol::CaptureExport as _;

    let copy = SharedResourceIdentity {
        engine: MSSQL,
        kind: SharedResourceKind::Node,
        namespace: culprit_model::NativeIdentity::new("logical"),
        native: culprit_model::NativeIdentity::new("copy"),
    };
    let known = |member: Option<&SharedResourceIdentity>, epoch: Option<&str>| {
        let partition = SourcePartition::InstanceLocal { member: member.cloned(), epoch: epoch.map(str::to_owned) };
        let (source, deadlock) = a_saved_deadlock(partition, "2026-10-01T04:00:00Z");
        let capture = culprit_model::CaptureIdentity { observation_id: "a-read".into(), revision: None };
        let is_exported = TelemetryRecord::export(&source, &capture, deadlock.clone()).is_ok();
        assert_eq!(source.partition_is_consistent(), is_exported);
        is_exported && incident_of_a_deadlock(&source, &deadlock).is_some()
    };
    assert!(known(Some(&copy), Some("first")));
    assert!(known(Some(&copy), None));
    assert!(!known(None, Some("first")));
    assert!(!known(None, None));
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
            ProviderIncident::Engine(EngineIncident::Mssql(MssqlDiagnosticIncident::AgentJobFailed(FailedRun {
                job: "aa100000-0000-0000-0000-000000000001".into(),
                run: run.into(),
                name: None,
            }))),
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
            ProviderIncident::Engine(EngineIncident::Postgres(PostgresDiagnosticIncident::SlotLost(
                PostgresSlotLoss { slot: "ledger".into(), reason: None, backend_start: None },
            ))),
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
            ProviderIncident::Engine(EngineIncident::Mysql(MysqlDiagnosticIncident::ChannelStopped(
                MysqlChannelFailure {
                    channel: String::new(),
                    receiver: Some(1236),
                    applier: None,
                    refused_login: None,
                    source_purged: false,
                },
            ))),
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
            ProviderIncident::Engine(EngineIncident::Mssql(MssqlDiagnosticIncident::MovementSuspended(
                SuspendedCopy { group: group.into(), database: database.into(), replica: replica.into(), reason: None },
            ))),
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
        serde_json::json!({
            "kind":"channel-stopped","channel":"","receiver":1236,"applier":null,"refused_login":null,"source_purged":false
        }),
        serde_json::json!({"kind":"movement-suspended","group":"g","database":"d","replica":"r","reason":null}),
        serde_json::json!({"kind":"agent-job-failed","job":"aa100000-0000-0000-0000-000000000001","run":"431"}),
        serde_json::json!({"kind":"tserver-memory-limit","node":"yb-1","used":"4310695936","limit":"4294967296"}),
        serde_json::json!({"kind":"thread-pool-group-stalled","group":1,"run":null,"running":{"kind":"not-asked"}}),
    ] {
        let incident: ProviderIncident = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(&incident).unwrap(), value);
        let mut mixed = value;
        mixed["wal"] = serde_json::json!("another family");
        assert!(serde_json::from_value::<ProviderIncident>(mixed).is_err());
    }
}
