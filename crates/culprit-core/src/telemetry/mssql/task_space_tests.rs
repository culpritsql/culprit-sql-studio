use super::{TaskSpaceObservation, TaskSpaceSnapshot};
use crate::telemetry::TelemetryRecord;
use culprit_model::Counter;
use culprit_model::plan::{ActivityClient, REDACTION_VERSION};
use culprit_model::{
    ActivityScopeBasis,
    identity::NativeIdentity,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_mssql::{
    read_sources::activity::TASK_SPACE,
    request_work::task_space::{TaskRequestCheck, TaskRequestContext, TaskRequestState},
};
use culprit_mssql_portable::reports::task_space::TaskSpaceIdentity;

fn observation() -> TaskSpaceObservation {
    TaskSpaceObservation {
        source: TASK_SPACE.id.into(),
        observed_at: "2026-11-13T10:00:00.2Z".into(),
        task: TaskSpaceIdentity { session_id: "42".into(), request_id: "0".into(), execution_context_id: "0".into() },
        native_database_id: "2".into(),
        bytes_per_page: 8192,
        user_allocated_pages: Some(Counter::new(u64::MAX)),
        user_deallocated_pages: Some(Counter::new(0)),
        internal_allocated_pages: None,
        internal_deallocated_pages: Some(Counter::new(9_007_199_254_740_993)),
        request: Some(crate::telemetry::activity::tests::request("42")),
        before_check: None,
        after_check: None,
        statement_identity: None,
        plan_identity: None,
    }
}
fn snapshot() -> TaskSpaceSnapshot {
    TaskSpaceSnapshot {
        source: TASK_SPACE.id.into(),
        observed_from: "2026-11-13T10:00:00.1Z".into(),
        observed_until: "2026-11-13T10:00:00.9Z".into(),
        observations: vec![observation()],
    }
}
fn checked() -> TaskSpaceObservation {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mut row = observation();
    row.before_check =
        Some(TaskRequestCheck { observed_at: "2026-11-13T10:00:00.3Z".into(), state: TaskRequestState::SameStatement });
    row.after_check =
        Some(TaskRequestCheck { observed_at: "2026-11-13T10:00:00.7Z".into(), state: TaskRequestState::SameStatement });
    row.request.as_mut().unwrap().statement = culprit_model::plan::DefinitionPayload::sql_with_grammar(
        "SELECT value FROM dbo.orders WHERE id=42",
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar(),
    );
    row.statement_identity = Some(NativeIdentity::new("native-sql-handle"));
    row.plan_identity = Some(NativeIdentity::new("native-plan-handle"));
    row
}

#[test]
fn task_counts_preserve_exact_values_zero_null_and_native_tuple_without_inventing_task_lifetime() {
    let mut row = observation();
    assert!(row.is_valid());
    assert_eq!(row.request_context(), TaskRequestContext::NativeJoinOnly);
    let key = row.key().unwrap();
    let encoded = serde_json::to_value(&row).unwrap();
    assert_eq!(encoded["user_allocated_pages"], "18446744073709551615");
    assert_eq!(encoded["user_deallocated_pages"], "0");
    assert!(encoded["internal_allocated_pages"].is_null());
    row.user_allocated_pages = Some(Counter::new(1));
    row.request.as_mut().unwrap().key.request.as_mut().unwrap().generation = "later-request-context".into();
    assert_eq!(
        row.key().unwrap(),
        key,
        "capture-local tuple does not claim persistent generation or counter continuity"
    );
    row.task.execution_context_id = "1".into();
    assert_ne!(row.key().unwrap(), key);
}

#[test]
fn changed_missing_and_unverified_contexts_preserve_counters_but_cannot_publish_stale_sql_or_handles() {
    for (state, context) in [
        (TaskRequestState::Changed, TaskRequestContext::Changed),
        (TaskRequestState::Missing, TaskRequestContext::Missing),
        (TaskRequestState::Unverified, TaskRequestContext::Unverified),
    ] {
        let mut row = checked();
        row.after_check.as_mut().unwrap().state = state;
        assert_eq!(row.request_context(), context);
        assert!(!row.is_valid());
        row.statement_identity = None;
        row.plan_identity = None;
        assert!(!row.is_valid(), "current SQL requires both matching request checks");
        row.request.as_mut().unwrap().statement =
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
        assert!(row.is_valid());
        assert_eq!(row.user_deallocated_pages, Some(Counter::new(0)));
    }
    let row = checked();
    assert_eq!(row.request_context(), TaskRequestContext::CheckedAtBounds);
    assert!(row.is_valid());
}

#[test]
fn associated_request_must_match_task_session_request_and_selected_database_scope() {
    for case in ["session", "request", "scope", "idle", "missing"] {
        let mut row = checked();
        match case {
            "session" => row.request.as_mut().unwrap().key.session.id = "43".into(),
            "request" => row.request.as_mut().unwrap().key.request.as_mut().unwrap().id = "1".into(),
            "scope" => row.request.as_mut().unwrap().scope = ActivityScopeBasis::SessionDatabase,
            "idle" => row.request.as_mut().unwrap().idle = true,
            "missing" => row.request = None,
            _ => unreachable!(),
        }
        assert!(!row.is_valid(), "{case}");
    }
    let row = observation();
    assert!(row.fits_database_capture("sample"));
    assert!(!row.fits_database_capture("another-db"));
}

#[test]
fn source_bounds_and_uniqueness_include_independent_request_check_clocks() {
    assert!(snapshot().is_valid());
    for case in ["source", "row-clock", "before-clock", "after-clock", "reversed-checks", "duplicate"] {
        let mut value = snapshot();
        value.observations[0] = checked();
        match case {
            "source" => value.observations[0].source = "other-source".into(),
            "row-clock" => value.observations[0].observed_at = "2026-11-13T10:00:01Z".into(),
            "before-clock" => {
                value.observations[0].before_check.as_mut().unwrap().observed_at = "2026-11-13T09:59:59Z".into()
            }
            "after-clock" => {
                value.observations[0].after_check.as_mut().unwrap().observed_at = "2026-11-13T10:00:01Z".into()
            }
            "reversed-checks" => {
                value.observations[0].before_check.as_mut().unwrap().observed_at = "2026-11-13T10:00:00.8Z".into()
            }
            "duplicate" => value.observations.push(value.observations[0].clone()),
            _ => unreachable!(),
        }
        assert!(!value.is_valid(), "{case}");
    }
}

#[test]
fn missing_native_measurements_are_not_zero_and_invalid_units_are_rejected() {
    let mut row = observation();
    row.user_allocated_pages = None;
    row.user_deallocated_pages = None;
    row.internal_deallocated_pages = None;
    assert!(row.is_valid());
    row.internal_allocated_pages = None;
    row.bytes_per_page = 0;
    assert!(!row.is_valid());
    row.bytes_per_page = 8192;
    row.task.session_id = "0".into();
    assert!(!row.is_valid());
}

#[test]
fn numeric_task_identity_aliases_cannot_duplicate_one_native_tuple_or_hide_a_zero_session() {
    for field in ["session", "zero-session", "request", "execution", "database"] {
        let mut row = observation();
        match field {
            "session" => row.task.session_id = "042".into(),
            "zero-session" => row.task.session_id = "00".into(),
            "request" => row.task.request_id = "00".into(),
            "execution" => row.task.execution_context_id = "00".into(),
            "database" => row.native_database_id = "02".into(),
            _ => unreachable!(),
        }
        assert!(!row.is_valid(), "{field}");
    }
}

#[test]
fn ordinary_task_redaction_preserves_native_client_context_and_redacts_only_qualified_sql() {
    let mut row = checked();
    row.request.as_mut().unwrap().client =
        Some(ActivityClient { application: Some("native-label".into()), user: None, host: None });
    let redaction_roster =
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    row.redact_for_grammar(redaction_roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar());
    assert_eq!(row.request.as_ref().unwrap().client.as_ref().unwrap().application.as_deref(), Some("native-label"));
    assert!(
        matches!(&row.request.as_ref().unwrap().statement, DefinitionPayload::Available {text,..} if !text.contains("42"))
    );
    assert!(row.is_valid());
}

#[test]
fn task_outer_source_and_key_are_bound_and_payload_inventory_points_to_the_exact_nested_statement() {
    let row = checked();
    let observation = crate::Observation::sample(
        row.source.clone(),
        row.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TaskSpace(Box::new(
            row,
        )))),
    );
    assert!(observation.is_valid());
    let mut wrong = observation.clone();
    wrong.source = "different-native-source".into();
    assert!(!wrong.is_valid());
    let mut wrong = observation.clone();
    wrong.key = "another-task-key".into();
    assert!(!wrong.is_valid());
    let record = TelemetryRecord::Operational(observation);
    let fields = record.definition_payloads().collect::<Vec<_>>();
    assert_eq!(fields.len(), 1);
    let serialized = serde_json::json!({"record":&record});
    assert_eq!(
        serialized.pointer(fields[0].pointer.as_ref()).unwrap(),
        &serde_json::to_value(fields[0].payload).unwrap()
    );
}

#[test]
fn a_shared_task_shows_its_client_and_hides_the_values_of_its_statement() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut scan: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    let mut row = checked();
    let request = row.request.as_mut().unwrap();
    scan.server.database = "private-task-database-canary".into();
    scan.identity.as_mut().unwrap().database.clone_from(&scan.server.database);
    request.database = Some(scan.server.database.clone());
    let sql = "SELECT value FROM dbo.orders WHERE secret=N'task-private-canary'";
    request.statement = DefinitionPayload::Available {
        text: sql.into(),
        sha256: culprit_model::Digest::sha256(sql.as_bytes()),
        redaction_version: REDACTION_VERSION,
        recompile_on_execution: None,
        is_cut: false,
    };
    request.client = Some(ActivityClient {
        application: Some("task-private-app-canary".into()),
        user: Some("task-private-user-canary".into()),
        host: None,
    });
    let mut evidence = snapshot();
    evidence.source = "private-task-source-canary".into();
    row.source.clone_from(&evidence.source);
    evidence.observations = vec![row.clone()];
    assert!(evidence.is_valid_for_database(&scan.server.database));
    culprit_mssql::facts::scan::set_task_space(&mut scan, Some(evidence)).unwrap();
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &scan)).unwrap();
    let task = &culprit_mssql::facts::scan::task_space(&shared).unwrap().observations[0];
    assert!(!serde_json::to_string(&shared).unwrap().contains("task-private-canary"));
    assert_eq!(task.request.as_ref().unwrap().client, row.request.as_ref().unwrap().client);
    assert_eq!(task.request.as_ref().unwrap().database, row.request.as_ref().unwrap().database);
    assert_eq!(task.task, row.task);
    assert_eq!(task.user_allocated_pages, row.user_allocated_pages);
    assert!(task.is_valid());
    assert_eq!(task.source, culprit_mssql::facts::scan::task_space(&shared).unwrap().source);
    assert_eq!(culprit_mssql::facts::scan::task_space(&scan).unwrap().observations[0], row);
    assert_eq!(
        serde_json::to_value(&shared).unwrap(),
        serde_json::to_value(
            crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap()
        )
        .unwrap()
    );
}

#[test]
fn empty_native_task_capture_still_claims_sql_server_after_round_trip() {
    let owner = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let foreign = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let mut value = snapshot();
    value.observations.clear();
    let bytes = serde_json::to_vec(&value).unwrap();
    let decoded: TaskSpaceSnapshot = serde_json::from_slice(&bytes).unwrap();
    assert!(decoded.is_valid());
    assert_eq!(serde_json::to_vec(&decoded).unwrap(), bytes);
    assert!(owner.admit_value(&decoded).is_ok());
    assert!(foreign.admit_value(&decoded).is_err());
}
