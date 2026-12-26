use super::{
    ActivityFrameEvidence, ActivityFrameRow, ActivityObservation, ActivityWait, CollectionDescription, ExportedRecord,
    ObjectDefinitionFact, SourceObservation, TelemetryRecord,
};
use crate::capture_fixtures::object_definitions::parameters::{ParameterEvidenceCase, parameter_evidence};
use culprit_core::telemetry::{ActivitySessionContext, SessionNativeContext};
use culprit_model::MeasurementScope;
use culprit_model::wait_resources::{ObservedWaitResource, WaitResourceKind};
use culprit_model::{
    ActivityKey, ActivityScopeBasis, NativeActivityIdentity,
    coverage::StateSourceCoverage,
    error_detail::CollectionStop,
    identity::{NativeIdentity, SessionLifecycle},
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
    time::SourceContinuity,
};
use culprit_mssql::activity::session_context::{MssqlRequestExecution, MssqlSessionContext, MssqlSessionTimeTokens};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityPopulation, ActivitySnapshotDescription, ActivityWaitOwner, SourcePartition,
    UnknownWaitOwner, activity::ActivityCounters,
};

/// What every poll of SQL Server says about the session of a running request.
pub fn running_mssql_session(
    row: &ActivityObservation,
    request: Option<MssqlRequestExecution>,
) -> ActivitySessionContext {
    let native = MssqlSessionContext {
        native_state: "running".into(),
        login_established: true,
        tds_protocol_version: None,
        elapsed_ms: None,
        session_database_id: None,
        session_database_name: None,
        request_database_id: None,
        times: MssqlSessionTimeTokens {
            login_without_offset: row.key.session.generation.clone(),
            last_request_start_without_offset: None,
            last_request_end_without_offset: None,
        },
        has_current_request: true,
        request_connection_id: None,
        idle_connection: None,
        request,
        transaction: None,
    };
    ActivitySessionContext {
        lifecycle: SessionLifecycle::Running,
        login_age_ms: None,
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: Some(Box::new(SessionNativeContext::Mssql(native))),
    }
}

pub fn activity_observation(statement: DefinitionPayload) -> ActivityObservation {
    ActivityObservation {
        session_context: None,
        blocking_status: ActivityBlockingStatus::Known,
        waiting_on_lock: None,
        key: ActivityKey {
            session: NativeActivityIdentity { id: "61".into(), generation: "2020-01-01T07:00:00.1533333".into() },
            request: Some(NativeActivityIdentity { id: "0".into(), generation: "native-request-generation".into() }),
            transaction: None,
        },
        idle: false,
        scope: ActivityScopeBasis::RequestDatabase,
        state: "suspended".into(),
        database: Some("db".into()),
        command: Some("SELECT".into()),
        last_request_age_ms: None,
        open_transactions: None,
        elapsed_ms: Some(culprit_model::Counter::new(9_007_199_254_740_993)),
        transaction_age_ms: None,
        session_counters: ActivityCounters {
            cpu_ms: Some(culprit_model::Counter::new(11)),
            logical_reads: Some(culprit_model::Counter::new(18_446_744_073_709_551_615)),
            ..Default::default()
        },
        request_counters: Some(ActivityCounters {
            cpu_ms: Some(culprit_model::Counter::new(0)),
            physical_reads: Some(culprit_model::Counter::new(0)),
            ..Default::default()
        }),
        wait: Some(ActivityWait {
            class: None,
            identified_resources: vec![],
            resources: None,
            native_type: Some("LCK_M_X".into()),
            elapsed_ms: Some(culprit_model::Counter::new(40_000)),
            owners: vec![ActivityWaitOwner::Session { id: "62".into(), generation: None }],
        }),
        query_hash: None,
        code: None,
        statement_identity: Some(
            NativeIdentity::new("AB".repeat(64))
                .qualified("native_object", "sys.dm_exec_requests.sql_handle")
                .qualified("database_id", "7")
                .qualified("statement_start_offset", "0")
                .qualified("statement_end_offset", "-1"),
        ),
        client: Some(ActivityClient {
            application: Some("collector-name".into()),
            user: Some(String::new().into()),
            host: None,
        }),
        statement,
        previous: None,
        statement_maintenance: None,
    }
}

pub fn activity_observation_sql(
    sql: &str,
    grammar: &culprit_model::dialect::grammar::GrammarProfile,
) -> ActivityObservation {
    let mut row = activity_observation(DefinitionPayload::sql_with_grammar(sql, grammar));
    row.statement_maintenance = Some(culprit_model::StatementMaintenance::classify_for_grammar(sql, grammar));
    row
}

/// Complete metadata, incomplete native coverage and genuinely empty/unavailable sources stay distinct.
pub fn activity_evidence_cases() -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mut first = activity_observation_sql(
        "SELECT payload FROM dbo.orders WHERE tenant_id=9264 AND token='private-activity-canary'",
        roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar(),
    );
    first.request_counters.as_mut().unwrap().page_server_reads =
        Some(culprit_model::Counter::new(9_007_199_254_740_993));
    first.waiting_on_lock = Some(true);
    let mut page = first.clone();
    page.key.session.id = "63".into();
    page.open_transactions = Some(0);
    page.elapsed_ms = Some(culprit_model::Counter::new(1));
    page.statement_identity = None;
    page.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    page.blocking_status = ActivityBlockingStatus::Unknown;
    page.waiting_on_lock = Some(false);
    page.wait = Some(ActivityWait {
        class: None,
        identified_resources: vec![ObservedWaitResource {
            kind: WaitResourceKind::MemoryPage,
            native: NativeIdentity::new("7:1:4144").qualified("source", "native-wait-resource"),
        }],
        native_type: Some("PAGELATCH_EX".into()),
        elapsed_ms: None,
        owners: vec![ActivityWaitOwner::Unknown { native_id: "-5".into(), reason: UnknownWaitOwner::UntrackedLatch }],
        resources: Some(vec![]),
    });
    let mut idle = first.clone();
    idle.key.session.id = "64".into();
    idle.key.request = None;
    idle.key.transaction = Some("native-transaction".into());
    idle.idle = true;
    idle.waiting_on_lock = None;
    idle.scope = ActivityScopeBasis::TransactionDatabase;
    idle.state = "idle".into();
    idle.open_transactions = Some(1);
    idle.elapsed_ms = None;
    idle.transaction_age_ms = Some(culprit_model::Counter::new(18_446_744_073_709_551_615));
    idle.request_counters = None;
    idle.wait = None;
    idle.statement_identity = None;
    idle.client = None;
    idle.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
    let rows = vec![first, page, idle].into_iter().map(TelemetryRecord::from).collect::<Vec<_>>();
    let source = frame(
        rows.len() as u32,
        Some("native-source-generation".into()),
        StateSourceCoverage::collected(culprit_core::source_id::SESSIONS.into(), rows.len() as u32),
    );
    let partial_rows = rows[..2].to_vec();
    let mut partial = StateSourceCoverage::observed(culprit_core::source_id::SESSIONS.into(), 2, false);
    partial.stopped = Some(CollectionStop::RowLimit);
    vec![
        (source, rows),
        (frame(3, None, partial), partial_rows),
        (
            frame(
                0,
                Some("native-source-generation".into()),
                StateSourceCoverage::collected(culprit_core::source_id::SESSIONS.into(), 0),
            ),
            vec![],
        ),
        (
            frame(
                0,
                None,
                StateSourceCoverage::unavailable(
                    culprit_core::source_id::SESSIONS.into(),
                    culprit_model::ErrorCode::PermissionDenied,
                    None,
                ),
            ),
            vec![],
        ),
    ]
}

/// A separate original Activity population for the controlled scalar cache entry. The SQL token and
/// session generations are recorded facts; no future completed-plan counter is copied into this frame.
pub fn scalar_blocking_activity_evidence() -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (plan_source, definitions) = parameter_evidence(ParameterEvidenceCase::AccessMismatch);
    let TelemetryRecord::ObjectDefinition(definition) = &definitions[0] else { unreachable!() };
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlRetainedPlan(native),
    )) = &definition.fact
    else {
        unreachable!()
    };
    let context = &native.context;
    let mut waiter = activity_observation(DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
    waiter.key.session.generation = "2020-01-01T11:00:00.0030000".into();
    waiter.key.request.as_mut().unwrap().generation = "2020-01-01T11:59:58.0030000".into();
    waiter.waiting_on_lock = Some(true);
    waiter.wait.as_mut().unwrap().native_type = Some("LCK_M_S".into());
    waiter.wait.as_mut().unwrap().owners =
        vec![ActivityWaitOwner::Session { id: "62".into(), generation: Some("2020-01-01T11:01:00.0030000".into()) }];
    waiter.statement_identity = Some(
        NativeIdentity::new(context.identity.sql_handle.trim_start_matches("0x"))
            .qualified("native_object", "sys.dm_exec_requests.sql_handle")
            .qualified("database_id", context.database_id.to_string())
            .qualified("statement_start_offset", context.identity.statement_start_bytes.to_string())
            .qualified("statement_end_offset", context.identity.statement_end_bytes.to_string()),
    );
    waiter.query_hash = context.query_hash.as_ref().map(|hash| hash.trim_start_matches("0x").to_owned());
    waiter.database = Some(plan_source.target.database().unwrap().database.clone());
    let mut owner = waiter.clone();
    owner.key = ActivityKey {
        session: NativeActivityIdentity { id: "62".into(), generation: "2020-01-01T11:01:00.0030000".into() },
        request: None,
        transaction: Some("native-original-blocker-transaction".into()),
    };
    owner.idle = true;
    owner.scope = ActivityScopeBasis::TransactionDatabase;
    owner.state = "sleeping".into();
    owner.command = None;
    owner.elapsed_ms = None;
    owner.open_transactions = Some(1);
    owner.transaction_age_ms = Some(culprit_model::Counter::new(40_000));
    owner.request_counters = None;
    owner.waiting_on_lock = Some(false);
    owner.wait = None;
    owner.statement_identity = None;
    owner.query_hash = None;
    let records = vec![waiter, owner].into_iter().map(TelemetryRecord::from).collect::<Vec<_>>();
    let SourcePartition::InstanceLocal { epoch, .. } = &plan_source.partition else { unreachable!() };
    let mut source =
        frame(2, epoch.clone(), StateSourceCoverage::collected(culprit_core::source_id::SESSIONS.into(), 2));
    source.target = plan_source.target;
    source.partition = plan_source.partition;
    let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { unreachable!() };
    snapshot.database_writable = Some(true);
    // A different native acquisition interval, not a simultaneous-plan or same-clock assertion.
    snapshot.observed_from = "2020-01-01T11:59:59.1000000Z".into();
    snapshot.at = "2020-01-01T11:59:59.1500000Z".into();
    snapshot.observed_until = "2020-01-01T11:59:59.2000000Z".into();
    let borrowed = records
        .iter()
        .map(|record| {
            let TelemetryRecord::Activity(observation) = record else { unreachable!() };
            ActivityFrameRow { observation, reference: None }
        })
        .collect::<Vec<_>>();
    ActivityFrameEvidence::new(&source, &borrowed, true).unwrap();
    (source, records)
}

fn frame(native_rows: u32, epoch: Option<String>, coverage: StateSourceCoverage) -> CollectionDescription {
    let description = CollectionDescription {
        partition: culprit_protocol::SourcePartition::Target,
        target: culprit_model::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "db",
            "fixture.invalid",
            1433,
            None,
        )
        .into(),
        source: culprit_core::source_id::SESSIONS.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            database_writable: None,
            epoch,
            observed_from: "2020-01-01T12:00:00.000000000Z".into(),
            at: "2020-01-01T12:00:00.000100000Z".into(),
            observed_until: "2020-01-01T12:00:00.000200000Z".into(),
            scope: MeasurementScope::Database,
            population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
            native_rows,
            counted: Default::default(),
            observations: coverage.records,
            coverage,
        }),
    };
    assert!(description.observation.activity().unwrap().is_valid());
    description
}

pub fn assert_activity_capture(
    capture: &culprit_core::evidence::EvidenceCapture,
    source: &CollectionDescription,
    rows: &[TelemetryRecord],
) {
    let roster = culprit_portable_roster::builtin_roster();
    assert!(capture.is_read_complete(), "{:?}", capture.gaps());
    assert_eq!(capture.source(), source);
    assert_eq!(capture.records().len(), rows.len());
    for record in rows {
        let expected = ExportedRecord::new_in(
            source,
            capture.capture(),
            record.clone(),
            roster.require(&source.target.engine()).unwrap(),
        )
        .unwrap();
        assert!(capture.records().iter().any(|row| row.row() == &expected), "exact native activity metadata");
        super::assert_redacted_definition_payloads(&expected.record);
    }
    let encoded = serde_json::to_string(capture.records()).unwrap();
    assert!(!encoded.contains("private-activity-canary"));
}
