//! Controlled current MySQL/MariaDB events replay through the ordinary authenticated operational envelope.
use super::{
    ActivityObservation, ActivityRequestFocus, CollectionDescription, CollectionRequest, CollectionSelection,
    CurrentRequestWorkProfile, ExportedRecord, FocusedRequestResult, SnapshotDataset, SourceObservation,
    StateSnapshotDescription, TelemetryRecord,
};
use crate::capture_fixtures::{Recovery, activity::activity_observation, assert_operational_capture};
use culprit_clickhouse_knowledge::evidence::{
    ClickHouseProcessInterval, clickhouse_running_actor, clickhouse_running_statement,
};
use culprit_model::Counter;
use culprit_model::{
    ActivityKey, ActivityScopeBasis, NativeActivityIdentity,
    coverage::StateSourceCoverage,
    error_detail::CollectionStop,
    identity::{
        FocusedRequestBinding, FocusedRequestMembership, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    },
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable, digest},
    time::SourceContinuity,
};
use culprit_model::{MeasurementScope, SourceState};
use culprit_mysql_knowledge::request_work::{
    MysqlCurrentRequestWork, MysqlCurrentRequestWorkObservation, MysqlStageEvent, MysqlStageObservation,
    MysqlStageUnavailable,
};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityPopulation, ActivitySnapshotDescription, CollectionBudget, CollectionSubject,
    DiagnosticEvidenceRef, SourcePartition,
};

pub mod mssql;
pub mod postgres_copy;

const SOURCE: &str = "mysql-current-request-work";
const EPOCH: &str = "private-current-work-native-process";
const PARENT_AT: &str = "2020-01-01T12:00:00Z";
const FROM: &str = "2020-01-01T12:00:01Z";
const UNTIL: &str = "2020-01-01T12:00:01.800000000Z";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Case {
    Matched,
    LogicalOriginal,
    Partial,
    SessionDatabase,
    UnlinkedStage,
    DisabledStage,
    DeniedStage,
    NoStage,
    MariaStage,
    Missing,
    Changed,
    Denied,
    LongSql,
}

pub fn current_request_work_evidence_cases() -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    use Case::*;
    [
        Matched,
        LogicalOriginal,
        Partial,
        SessionDatabase,
        UnlinkedStage,
        DisabledStage,
        DeniedStage,
        NoStage,
        MariaStage,
        Missing,
        Changed,
        Denied,
        LongSql,
    ]
    .into_iter()
    .map(evidence)
    .collect()
}

fn evidence(case: Case) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap();
    let sql = if case == Case::LongSql {
        format!(
            "SELECT {} FROM orders WHERE customer_id=9264",
            (0..180).map(|index| format!("private_current_column_{index}")).collect::<Vec<_>>().join(",")
        )
    } else {
        "SELECT customer_id FROM orders WHERE customer_id=9264 AND token='private-current-work-sql'".into()
    };
    let (parent_source, original) = original(case, &sql);
    let focus = focus_from_original(parent_source.clone(), original);
    let binding = match case {
        Case::LogicalOriginal => FocusedRequestBinding::UnverifiedOriginalScope,
        Case::Missing => FocusedRequestBinding::ParticipantMissing,
        Case::Changed => FocusedRequestBinding::ParticipantChanged,
        _ => FocusedRequestBinding::Matched,
    };
    let membership = match case {
        Case::Missing | Case::Changed => FocusedRequestMembership::NotObserved,
        Case::Denied => FocusedRequestMembership::Unavailable,
        _ => FocusedRequestMembership::Observed,
    };
    let stage = match case {
        Case::UnlinkedStage => MysqlStageObservation::Unlinked,
        Case::DisabledStage => {
            MysqlStageObservation::Unavailable { reason: MysqlStageUnavailable::InstrumentationDisabled }
        }
        Case::DeniedStage => MysqlStageObservation::Unavailable { reason: MysqlStageUnavailable::PermissionDenied },
        Case::NoStage => MysqlStageObservation::NotObserved,
        _ => MysqlStageObservation::Observed {
            event: Box::new(MysqlStageEvent {
                thread_id: "107".into(),
                event_id: "4".into(),
                nesting_event_id: "3".into(),
                nesting_event_type: "STATEMENT".into(),
                event_name: "stage/sql/copy to tmp table".into(),
                timer_start_ps: None,
                timer_wait_ps: Some(Counter::new(0)),
                work_completed: (case != Case::MariaStage).then(|| Counter::new(9_007_199_254_740_993)),
                work_estimated: (case != Case::MariaStage).then(|| Counter::new(42)),
            }),
        },
    };
    let rows = if membership == FocusedRequestMembership::Observed {
        let point = MysqlCurrentRequestWorkObservation {
            observed_at: FROM.into(),
            actor: focus.original.key.clone(),
            database: "db".into(),
            scope: focus.original.scope,
            statement_identity: focus.statement_identity.clone().unwrap(),
            statement: DefinitionPayload::sql_with_grammar(
                &sql,
                roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap().grammar(),
            ),
            work: Box::new(MysqlCurrentRequestWork {
                thread_id: "107".into(),
                statement_event_id: "3".into(),
                timer_start_ps: "0".into(),
                timer_wait_ps: Some(Counter::new(u64::MAX)),
                rows_examined: Some(Counter::new(9_007_199_254_740_993)),
                rows_sent: Some(Counter::new(0)),
                created_tmp_tables: Some(Counter::new(1)),
                created_tmp_disk_tables: Some(Counter::new(0)),
                sort_merge_passes: None,
                stage,
            }),
        };
        vec![TelemetryRecord::Operational(culprit_core::Observation::engine_sample(
            SOURCE,
            point.key().unwrap(),
            culprit_core::facts::MysqlFact::CurrentRequestWork(Box::new(point)).into(),
        ))]
    } else {
        vec![]
    };
    let complete = !matches!(
        case,
        Case::Partial
            | Case::SessionDatabase
            | Case::UnlinkedStage
            | Case::DisabledStage
            | Case::DeniedStage
            | Case::Missing
            | Case::Changed
            | Case::Denied
    );
    let mut coverage = if case == Case::Denied {
        StateSourceCoverage::unavailable(SOURCE.into(), culprit_model::ErrorCode::PermissionDenied, None)
    } else {
        StateSourceCoverage::observed(SOURCE.into(), rows.len() as u32, complete)
    };
    if !complete {
        coverage.stopped = Some(CollectionStop::SourceUnavailable);
    }
    let source = CollectionDescription {
        target: parent_source.target,
        partition: partition(case),
        source: SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::current_request_work(
            CurrentRequestWorkProfile::MysqlStatementEvent,
            StateSnapshotDescription {
                dataset: SnapshotDataset::CurrentRequestWork,
                observed_from: FROM.into(),
                observed_until: UNTIL.into(),
                records: rows.len() as u32,
                sources: vec![coverage],
            },
            Box::new(FocusedRequestResult {
                focus: Some(Box::new(focus.clone())),
                database_writable: Some(true),
                binding,
                membership,
            }),
        ),
    };
    assert!(
        source
            .matches_request(&CollectionRequest {
                subject: CollectionSubject::Database,
                selection: CollectionSelection::focused_request_snapshot(
                    SnapshotDataset::CurrentRequestWork,
                    Box::new(focus)
                ),
                budget: CollectionBudget::default()
            })
            .is_ok()
    );
    for record in &rows {
        let TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
                    culprit_core::facts::MysqlFact::CurrentRequestWork(point),
                )),
            ..
        }) = record
        else {
            unreachable!()
        };
        assert!(point.is_valid());
        record.validate_retained_native_row(&source).unwrap();
    }
    (source, rows)
}

pub fn clickhouse_current_request_work_evidence() -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, mut original) = original(Case::Matched, "");
    let db = culprit_model::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::CLICKHOUSE,
        "db",
        "fixture.invalid",
        8123,
        Some("node-a".into()),
    );
    source.target = db.into();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else { panic!() };
    member.engine = culprit_portable_roster::engine_ids::CLICKHOUSE;
    member.kind = SharedResourceKind::Node;
    source.source = "system.processes".into();
    let SourceObservation::Activity { snapshot: header, .. } = &mut source.observation else { panic!() };
    header.database_writable = None;
    header.coverage.source = source.source.clone();
    header.population = ActivityPopulation::InitialQueriesInCurrentDatabase;
    header.scope = MeasurementScope::Node;
    original.scope = ActivityScopeBasis::SessionDatabase;
    original.key = clickhouse_running_actor("reader", "client-query", "75000000").unwrap();
    original.statement_identity = clickhouse_running_statement(&original.key);
    original.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    let focus = focus_from_original(source.clone(), original);
    use culprit_clickhouse_knowledge::evidence::{
        ClickhouseFact, CurrentRequestWork, RequestCounters, RequestWorkScope,
    };
    let point = CurrentRequestWork {
        actor: focus.original.key.clone(),
        scope: RequestWorkScope::SessionDatabase,
        database: "db".into(),
        statement_identity: focus.statement_identity.clone().unwrap(),
        statement: focus.original.statement.clone(),
        observed_at: FROM.into(),
        work: RequestCounters {
            elapsed_us: culprit_model::Counter::new(30_000_000),
            read_bytes: culprit_model::Counter::new(9_007_199_254_740_993),
            read_rows: culprit_model::Counter::new(32),
            written_rows: culprit_model::Counter::new(0),
            written_bytes: culprit_model::Counter::new(0),
            memory_bytes: Some(culprit_model::Counter::new(0)),
            cpu_us: None,
            slept_us: None,
        },
        interval: ClickHouseProcessInterval { before_seconds: 100, after_seconds: 100 },
    };
    let rows = vec![TelemetryRecord::Operational(
        culprit_core::facts::clickhouse::capture_observation(
            source.source.as_str(),
            ClickhouseFact::CurrentRequestWork(Box::new(point)),
        )
        .unwrap(),
    )];
    source.observation = SourceObservation::current_request_work(
        CurrentRequestWorkProfile::ClickHouseProcess,
        StateSnapshotDescription {
            dataset: SnapshotDataset::CurrentRequestWork,
            observed_from: FROM.into(),
            observed_until: UNTIL.into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected(source.source.clone(), 1)],
        },
        Box::new(FocusedRequestResult {
            focus: Some(Box::new(focus)),
            database_writable: None,
            binding: FocusedRequestBinding::Matched,
            membership: FocusedRequestMembership::Observed,
        }),
    );
    (source, rows)
}

fn focus_from_original(parent_source: CollectionDescription, original: ActivityObservation) -> ActivityRequestFocus {
    let roster = culprit_portable_roster::builtin_roster();
    let recovery = Recovery::capture(
        "fixture:current-work-parent",
        &digest(b"current-work-native-schema"),
        parent_source.clone(),
        vec![TelemetryRecord::from(original.clone())],
        830_001,
    );
    let exported = ExportedRecord::new_in(
        &parent_source,
        &recovery.manifest.capture,
        TelemetryRecord::from(original.clone()),
        roster.require(&parent_source.target.engine()).unwrap(),
    )
    .unwrap();
    let reference =
        DiagnosticEvidenceRef::from_export(&parent_source, &recovery.manifest.capture_manifest_sha256, &exported, 0)
            .unwrap();
    let focus = ActivityRequestFocus {
        parent: reference,
        target: parent_source.target.clone(),
        partition: parent_source.partition.clone(),
        database_writable: parent_source.observation.activity().unwrap().database_writable,
        source: parent_source.source.clone(),
        epoch: EPOCH.into(),
        original_observed_at: PARENT_AT.into(),
        statement_identity: original.statement_identity.clone(),
        original,
    };
    assert!(focus.matches_parent(&parent_source, &focus.original, &focus.parent));
    focus
}

fn original(case: Case, sql: &str) -> (CollectionDescription, ActivityObservation) {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap();
    let mut row = activity_observation(DefinitionPayload::sql_with_grammar(
        sql,
        roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap().grammar(),
    ));
    row.key = ActivityKey {
        session: NativeActivityIdentity { id: "7".into(), generation: "107".into() },
        request: Some(NativeActivityIdentity { id: "3".into(), generation: "0".into() }),
        transaction: None,
    };
    row.statement_identity = culprit_mysql_knowledge::activity::activity_statement_identity(
        &row.key.session,
        row.key.request.as_ref().unwrap(),
    );
    row.state = "executing".into();
    row.command = Some("Query".into());
    row.wait = None;
    row.waiting_on_lock = None;
    row.blocking_status = ActivityBlockingStatus::Unknown;
    row.elapsed_ms = None;
    row.session_counters = Default::default();
    row.request_counters = Some(Default::default());
    row.scope = if case == Case::SessionDatabase {
        ActivityScopeBasis::SessionDatabase
    } else {
        ActivityScopeBasis::RequestDatabase
    };
    row.client = Some(ActivityClient {
        application: None,
        user: Some("private-current-work-login".into()),
        host: Some("private-current-work-client".into()),
    });
    let source = CollectionDescription {
        target: culprit_model::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MYSQL,
            "db",
            "fixture.invalid",
            3306,
            None,
        )
        .into(),
        partition: if case == Case::LogicalOriginal { SourcePartition::Target } else { partition(case) },
        source: "mysql-current-activity".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            epoch: Some(EPOCH.into()),
            database_writable: Some(true),
            observed_from: PARENT_AT.into(),
            observed_until: PARENT_AT.into(),
            at: PARENT_AT.into(),
            scope: MeasurementScope::Database,
            population: ActivityPopulation::DefaultDatabaseConnections,
            native_rows: 1,
            counted: Default::default(),
            observations: 1,
            coverage: StateSourceCoverage::collected("mysql-current-activity".into(), 1),
        }),
    };
    (source, row)
}

fn partition(case: Case) -> SourcePartition {
    let uuid = "f54a461c-0001-4000-8000-000000000001";
    let member = if case == Case::MariaStage {
        SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::MYSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("mariadb-server-uid"),
            native: NativeIdentity::new("q83hHHfky00d9QAi5bwmy+JVlfE="),
        }
    } else {
        SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::MYSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("mysql-server").qualified("server_uuid", uuid),
            native: NativeIdentity::new(uuid),
        }
    };
    SourcePartition::InstanceLocal { member: Some(member), epoch: Some(EPOCH.into()) }
}

pub fn assert_current_request_work_capture(
    capture: &culprit_core::evidence::EvidenceCapture,
    source: &CollectionDescription,
    rows: &[TelemetryRecord],
) {
    assert_operational_capture(capture, source, rows);
    let Some((_, snapshot, result)) = source.observation.current_request_work_result() else {
        panic!("current request work header")
    };
    assert_eq!(snapshot.dataset, SnapshotDataset::CurrentRequestWork);
    assert!(result.focus.as_ref().unwrap().is_valid());
    for row in capture.records() {
        let TelemetryRecord::Operational(culprit_core::Observation {
            body: culprit_core::ObservationBody::Engine(fact),
            ..
        }) = &row.row().record
        else {
            panic!("current request work point")
        };
        row.row().record.validate_retained_native_row(source).unwrap();
        match fact {
            culprit_core::facts::EngineFact::Clickhouse(
                culprit_clickhouse_knowledge::evidence::ClickhouseFact::CurrentRequestWork(point),
            ) => {
                assert_eq!(&point.actor, result.expected_actor().unwrap());
                assert_eq!(point.work.read_bytes.get(), 9_007_199_254_740_993);
            }
            culprit_core::facts::EngineFact::Mysql(culprit_core::facts::MysqlFact::CurrentRequestWork(point)) => {
                assert_eq!(&point.actor, result.expected_actor().unwrap());
                assert_eq!(point.work.rows_examined, Some(Counter::new(9_007_199_254_740_993)));
                assert_eq!(point.work.created_tmp_disk_tables, Some(Counter::new(0)));
                assert!(point.work.sort_merge_passes.is_none());
                assert!(
                    point.work.stage != MysqlStageObservation::Unlinked
                        || snapshot.sources[0].state == SourceState::Partial
                );
            }
            culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::CurrentRequestWork(point)) => {
                assert_eq!(&point.actor, result.expected_actor().unwrap());
                assert_eq!(point.work.reads, Some(Counter::new(9_007_199_254_740_993)));
                assert_eq!(point.work.writes, Some(Counter::new(0)));
                assert_eq!(point.work.logical_reads, None);
                assert!(point.work.is_valid());
            }
            culprit_core::facts::EngineFact::Postgres(culprit_core::facts::PostgresFact::CurrentRequestWork(point)) => {
                assert_eq!(&point.actor, result.expected_actor().unwrap());
                assert_eq!(point.progress.bytes_processed, Some(Counter::new(9_007_199_254_740_993)));
                assert_eq!(point.progress.bytes_total, Some(Counter::new(0)));
                assert_eq!(point.progress.tuples_processed, Some(Counter::new(9_007_199_254_740_993)));
                assert_eq!(point.progress.relation_oid, "0");
            }
            _ => panic!("current request work point"),
        }
    }
}
