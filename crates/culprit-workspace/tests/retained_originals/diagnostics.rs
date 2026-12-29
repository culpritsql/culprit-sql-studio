use crate::capture_fixtures::diagnostic_originals::{DiagnosticOriginalCase, diagnostic_original_evidence};
use culprit_clickhouse_knowledge::own_conditions::ClickhouseCondition;
use culprit_core::telemetry::{
    DiagnosticOriginalCondition, DiagnosticSourceKind, EngineCondition, EngineConditionSource, EngineIncident,
    ProviderIncident, TelemetryRecord, diagnostic_original_source_kind,
};
use culprit_model::plan::digest;
use culprit_mssql::dataset::IncidentFamily;
use culprit_mssql::diagnostic_incident::MssqlDiagnosticIncident;
use culprit_mssql::diagnostic_signal::original::MssqlOriginalCondition;
use culprit_mssql::native_failures::extended_events::LoggedEvent;
use culprit_mysql_knowledge::own_conditions::MysqlOriginalCondition;
use culprit_postgres_knowledge::own_conditions::PostgresOriginalCondition;
use culprit_protocol::CollectionTarget;

#[test]
fn task_space_incidents_require_observed_positive_pages_in_the_checked_request() {
    use DiagnosticOriginalCase as Case;

    for (case, expected) in [(Case::Temporary, true), (Case::TemporaryZero, false), (Case::TemporaryUnknown, false)] {
        let (source, rows) = diagnostic_original_evidence(case);
        assert_eq!(
            diagnostic_original_source_kind(&source),
            Some(DiagnosticSourceKind::Engine(EngineConditionSource::Mssql(IncidentFamily::TaskSpace)))
        );
        let retained = serde_json::from_slice::<Vec<TelemetryRecord>>(&serde_json::to_vec(&rows).unwrap()).unwrap();
        let qualifies = |rows: &[TelemetryRecord]| {
            rows.iter().any(|row| {
                matches!(
                    DiagnosticOriginalCondition::from_record(&source, row),
                    Some(DiagnosticOriginalCondition::Engine(EngineCondition::Mssql(
                        MssqlOriginalCondition::TemporarySpace { .. }
                    )))
                )
            })
        };
        assert_eq!(qualifies(&rows), expected);
        assert_eq!(qualifies(&retained), expected);
    }
}

#[test]
fn agent_history_reports_only_failed_run_summaries_with_the_original_key() {
    use crate::capture_fixtures::mssql_agent_jobs::{MssqlAgentJobsCase as Case, mssql_agent_jobs_evidence};

    for (case, expected) in
        [(Case::Failed, true), (Case::Retry, false), (Case::InProgress, false), (Case::Denied, false)]
    {
        let (source, mut rows) = mssql_agent_jobs_evidence(case);
        // The common reading records step 1. Its status cannot stand in for the whole run.
        for record in &mut rows {
            assert!(DiagnosticOriginalCondition::from_record(&source, record).is_none());
            if let TelemetryRecord::Operational(point) = record
                && let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::MssqlAgentHistory(run),
                )) = &mut point.body
            {
                run.step_id = "0".into();
                run.stored_step_name = None;
            }
        }
        let mut retained = serde_json::from_slice::<Vec<TelemetryRecord>>(&serde_json::to_vec(&rows).unwrap()).unwrap();
        let condition = |row: &TelemetryRecord| DiagnosticOriginalCondition::from_record(&source, row);
        let incidents = |rows: &[TelemetryRecord]| rows.iter().filter_map(condition).collect::<Vec<_>>();
        let live = incidents(&rows);
        assert_eq!(live.len(), usize::from(expected));
        assert_eq!(incidents(&retained), live);
        for record in &mut retained {
            if matches!(
                condition(record),
                Some(DiagnosticOriginalCondition::Provider {
                    incident: ProviderIncident::Engine(EngineIncident::Mssql(
                        MssqlDiagnosticIncident::AgentJobFailed { .. }
                    ))
                })
            ) {
                let TelemetryRecord::Operational(point) = record else { panic!() };
                point.key = digest(b"unrelated run");
            }
        }
        assert!(incidents(&retained).is_empty());
    }
}

#[test]
fn columnar_incident_requires_the_exact_native_point_and_its_original_scope() {
    let (source, row) = crate::capture_fixtures::clickhouse::clickhouse_failure();
    let expected = DiagnosticOriginalCondition::from_record(&source, &row).unwrap();
    assert!(matches!(
        expected,
        DiagnosticOriginalCondition::Engine(EngineCondition::Clickhouse(ClickhouseCondition::Recorded(_)))
    ));
    let mut retained = serde_json::from_slice::<TelemetryRecord>(&serde_json::to_vec(&row).unwrap()).unwrap();
    assert_eq!(DiagnosticOriginalCondition::from_record(&source, &retained), Some(expected));
    let mut foreign_scope = source.clone();
    let CollectionTarget::Database(target) = &mut foreign_scope.target else { panic!() };
    target.database = "inventory".into();
    assert!(DiagnosticOriginalCondition::from_record(&foreign_scope, &retained).is_none());
    let TelemetryRecord::Operational(point) = &mut retained else { panic!() };
    point.key = digest(b"another position");
    assert!(DiagnosticOriginalCondition::from_record(&source, &retained).is_none());
}

#[test]
fn original_failure_points_keep_their_owner_and_the_owners_incident_verdict_on_readback() {
    let fixtures = [
        (
            DiagnosticOriginalCase::MysqlError,
            DiagnosticOriginalCondition::Engine(EngineCondition::Mysql(MysqlOriginalCondition::Error {
                error: "MY-010935".into(),
            })),
        ),
        (
            DiagnosticOriginalCase::PostgresFailure,
            DiagnosticOriginalCondition::Engine(EngineCondition::Postgres(PostgresOriginalCondition::Failure {
                error: "53200".into(),
                only_at: None,
            })),
        ),
        (
            DiagnosticOriginalCase::MssqlExtendedEvent,
            DiagnosticOriginalCondition::Engine(EngineCondition::Mssql(MssqlOriginalCondition::ExtendedEvent(
                LoggedEvent { error: "701".into(), only_at: None },
            ))),
        ),
    ]
    .map(|(case, expected)| (diagnostic_original_evidence(case), expected));
    for ((source, rows), condition) in &fixtures {
        let shows =
            |row: &&TelemetryRecord| DiagnosticOriginalCondition::from_record(source, row).as_ref() == Some(condition);
        let live = rows.iter().find(shows).unwrap();
        let retained = serde_json::from_slice::<TelemetryRecord>(&serde_json::to_vec(live).unwrap()).unwrap();
        assert_eq!(DiagnosticOriginalCondition::from_record(source, &retained).as_ref(), Some(condition));
        for ((foreign_source, _), _) in &fixtures {
            if foreign_source.target.engine() != source.target.engine() {
                assert!(DiagnosticOriginalCondition::from_record(foreign_source, &retained).is_none());
            }
        }
    }
    for case in [DiagnosticOriginalCase::MysqlWarning, DiagnosticOriginalCase::MssqlRoutineError] {
        let (source, rows) = diagnostic_original_evidence(case);
        assert_eq!(diagnostic_original_source_kind(&source), Some(DiagnosticSourceKind::NativeFailures));
        assert!(rows.iter().all(|row| DiagnosticOriginalCondition::from_record(&source, row).is_none()));
    }
}
