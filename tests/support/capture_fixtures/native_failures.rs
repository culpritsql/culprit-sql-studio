//! The same native diagnostics exercise SDK consumers and both physical warehouse adapters.
use super::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord};
use crate::capture_fixtures::fixture;
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::{ActivityClient, DefinitionPayload},
};
use culprit_mssql_portable::plan::{MssqlExtendedEventKind, MssqlExtendedEventObservation};
use culprit_mysql_knowledge::native_failures::error_log::MysqlErrorLogObservation;
use culprit_postgres_knowledge::native_failures::PostgresLogFailureObservation;
use culprit_postgres_knowledge::native_failures::deadlock::{
    PostgresLogDeadlock, PostgresLogDeadlockProcess, PostgresLogDeadlockResource,
};
use culprit_protocol::CollectionTarget;
use culprit_protocol::declared_reads::ReadRow;

pub fn native_failure_evidence_cases() -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    vec![mysql(), postgres(), mssql()]
}

fn mysql() -> (CollectionDescription, Vec<TelemetryRecord>) {
    let rows = [Some(u64::MAX.to_string()), Some(u64::MAX.to_string()), Some("0".into()), None]
        .into_iter()
        .enumerate()
        .map(|(position, thread_id)| {
            let row = MysqlErrorLogObservation {
                position: position as u32,
                logged_at: "2020-01-01T12:00:00.123456Z".into(),
                thread_id,
                priority: "Error".into(),
                error_code: if position == 3 { None } else { Some("MY-010935".into()) },
                subsystem: if position == 3 { None } else { Some("Server".into()) },
                message: None,
            };
            (
                row.key().unwrap(),
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
                    culprit_mysql_knowledge::facts::MysqlFact::MysqlErrorLog(Box::new(row)),
                )),
            )
        })
        .collect();
    let source = culprit_mysql_knowledge::reads::sources::NATIVE_FAILURES.name;
    capture(culprit_portable_roster::engine_ids::MYSQL, source, rows, true)
}

fn postgres() -> (CollectionDescription, Vec<TelemetryRecord>) {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let statement = DefinitionPayload::sql_with_grammar(
        "UPDATE app.items SET payload='private-pg-log-canary' WHERE item_id=9264",
        roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap().grammar(),
    );
    let allocation = PostgresLogFailureObservation {
        position: 0,
        timestamp: "2020-01-01 10:00:01.123 EET".into(),
        timestamp_utc: None,
        sql_state: "53200".into(),
        severity: Some("ERROR".into()),
        database: Some("affected-app".into()),
        process_id: Some("539".into()),
        session_id: Some("6915c000.21b".into()),
        session_start: Some("2020-01-01 09:30:00 EET".into()),
        session_line_number: Some("7".into()),
        virtual_transaction_id: Some("4/42".into()),
        transaction_id: Some("838".into()),
        query_id: Some(i64::MIN.to_string()),
        leader_process_id: Some("0".into()),
        backend_type: Some("client backend".into()),
        client: ActivityClient {
            application: Some("orders-api".into()),
            user: Some("app_writer".into()),
            host: Some("client.invalid".into()),
        },
        statement,
        deadlock: None,
    };
    assert!(allocation.is_valid());
    let mut deadlock = allocation.clone();
    deadlock.position = 1;
    deadlock.sql_state = "40P01".into();
    let DefinitionPayload::Available { text, .. } = &deadlock.statement else { unreachable!() };
    deadlock.deadlock = Some(PostgresLogDeadlock {
        id: culprit_model::Digest::sha256(b"deadlock"),
        processes: vec![
            PostgresLogDeadlockProcess {
                process_id: "539".into(),
                victim: true,
                wait_mode: Some("ShareLock".into()),
                statement: Some(text.clone()),
            },
            PostgresLogDeadlockProcess {
                process_id: "545".into(),
                victim: false,
                wait_mode: Some("ShareLock".into()),
                statement: None,
            },
        ],
        resources: vec![
            PostgresLogDeadlockResource {
                native_id: "transaction 838".into(),
                kind: "transaction".into(),
                relation: None,
                holder: "545".into(),
                waiter: "539".into(),
                wait_mode: "ShareLock".into(),
            },
            PostgresLogDeadlockResource {
                native_id: "transaction 837".into(),
                kind: "transaction".into(),
                relation: None,
                holder: "539".into(),
                waiter: "545".into(),
                wait_mode: "ShareLock".into(),
            },
        ],
        pattern: culprit_model::deadlock::DeadlockPattern::OppositeOrder,
    });
    assert!(deadlock.is_valid());
    capture(
        culprit_portable_roster::engine_ids::POSTGRES,
        "native-structured-feed",
        vec![
            (
                allocation.key().unwrap(),
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                    culprit_postgres_knowledge::facts::PostgresFact::PostgresLog(Box::new(allocation)),
                )),
            ),
            (
                deadlock.key().unwrap(),
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                    culprit_postgres_knowledge::facts::PostgresFact::PostgresLog(Box::new(deadlock)),
                )),
            ),
        ],
        false,
    )
}

fn capture(
    engine: culprit_model::EngineId,
    native_source: &str,
    native: Vec<(String, culprit_core::ObservationBody)>,
    complete_scope: bool,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut manifest, _) = fixture();
    manifest.source.target = CollectionTarget::Shared(SharedResourceIdentity {
        engine,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("fixture-native-server"),
        native: NativeIdentity::new("fixture-native-instance").qualified("native_endpoint", "fixture.invalid:5432"),
    });
    manifest.source.source = "native-diagnostic-capture".into();
    manifest.source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::NativeFailures,
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        records: native.len() as u32,
        sources: vec![StateSourceCoverage::observed(native_source.into(), native.len() as u32, complete_scope)],
    });
    let records = native
        .into_iter()
        .map(|(key, fact)| TelemetryRecord::Operational(culprit_core::Observation::sample(native_source, key, fact)))
        .collect();
    (manifest.source, records)
}

fn mssql() -> (CollectionDescription, Vec<TelemetryRecord>) {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mut attention = MssqlExtendedEventObservation {
        position: 0,
        kind: MssqlExtendedEventKind::Attention { native_duration: Some("9007199254740993".into()) },
        timestamp: Some("2020-01-01T12:00:00.1234567Z".into()),
        timestamp_utc: Some("2020-01-01T12:00:00.123456700Z".into()),
        event_sequence: Some(u64::MAX.to_string()),
        is_told_elsewhere: false,
        session_id: Some("59".into()),
        request_id: None,
        transaction_id: Some("0".into()),
        database_id: Some("8".into()),
        database: Some("native-context-only".into()),
        client: Some(ActivityClient { application: Some("native-client-label".into()), user: None, host: None }),
        statement: DefinitionPayload::sql_with_grammar(
            "SELECT 'private-xe-canary' WHERE 1=42",
            roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar(),
        ),
    };
    assert!(attention.is_valid());
    let wrap = |row: MssqlExtendedEventObservation| {
        (
            row.key().unwrap(),
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlExtendedEvent(Box::new(row.into())),
            )),
        )
    };
    let mut rows = vec![wrap(attention.clone())];
    attention.position = 1;
    attention.kind = MssqlExtendedEventKind::ErrorReported {
        number: 701,
        severity: 17,
        state: 1,
        intercepted: Some(false),
        user_defined: None,
    };
    attention.timestamp = Some("2020-01-01T12:00:00".into());
    attention.timestamp_utc = None;
    rows.push(wrap(attention.clone()));
    attention.position = 2;
    attention.kind = MssqlExtendedEventKind::DeadlockReport { graphs: 1 };
    rows.push(wrap(attention));
    capture(culprit_portable_roster::engine_ids::MSSQL, culprit_core::source_id::NATIVE_FAILURES, rows, false)
}
