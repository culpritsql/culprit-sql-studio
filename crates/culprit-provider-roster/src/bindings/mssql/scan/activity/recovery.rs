//! Readable-secondary recovery source tests through the installed `MssqlBinding`.

use super::super::super::MssqlBinding;
use crate::mssql::captures::CaptureBinding;
use crate::mssql::{EngineFact, MssqlFact, telemetry::*};
use crate::{TelemetryProvider, TelemetryRequest};
use culprit_core::ObservationBody;
use culprit_model::{ActivityKey, NativeActivityIdentity, NativeIdentity};
use culprit_model::{
    CaptureIdentity, CaptureRevision, coverage::StateSourceCoverage, plan::digest, time::SourceContinuity,
};
use culprit_mssql::activity::reads::held::telemetry::recovery::RecoveryRequest;
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql_host::native::capture_recipes::DECLARED;
use culprit_mssql_provider::{
    capture_budgets,
    native_test_support::scripted::{
        self, ScriptError, cache as native, database_context, instance_epoch, instance_metadata, replace,
    },
};
use culprit_protocol::{
    ActivityPopulation, ActivitySnapshotDescription, CollectionBudget, CollectionSubject, CollectionTarget,
    DiagnosticEvidenceRef, NativeReadContext, SourceShutdown, TelemetryStream,
};

const ID: &str = "11111111-2222-3333-4444-555555555555";

fn read_only_authority(at: &str) -> NativeRow {
    replace(
        &database_context(3),
        &[("observed_at", Val::Text(at.into())), ("updateability", Val::Text("READ_ONLY".into()))],
    )
}

fn selected_row(at: &str) -> NativeRow {
    NativeRow::of(&[
        ("ordinal", Val::Int(0)),
        ("observed_at", Val::Text(at.into())),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("checked_session_id", Val::Int(42)),
        ("checked_session_generation", Val::Text("2020-01-01T04:00:00.0030000".into())),
        ("checked_request_id", Val::Int(0)),
        ("checked_request_generation", Val::Text("2020-01-01T05:59:00.0030000".into())),
        ("checked_sql_handle", Val::Text("AABB".into())),
        ("checked_begin", Val::Int(0)),
        ("checked_end", Val::Int(-1)),
        ("checked_database_id", Val::Int(7)),
        ("checked_plan_handle", Val::Text("CCDD".into())),
        ("checked_query_hash", Val::Text("0123456789ABCDEF".into())),
        ("checked_plan_hash", Val::Text("FEDCBA9876543210".into())),
        ("checked_wait_type", Val::Null),
        ("checked_wait_resource", Val::Null),
        ("work_database_id", Val::Int(7)),
        ("work_database_name", Val::Text("shop".into())),
        ("work_elapsed_ms", Val::Int(250)),
        ("work_cpu_ms", Val::Int(120)),
        ("work_reads", Val::Int(10)),
        ("work_writes", Val::Int(0)),
        ("work_logical_reads", Val::Int(500)),
        ("work_rows_returned", Val::Int(25)),
    ])
}

fn ag_layout() -> NativeRow {
    NativeRow::of(&[
        ("hadr_enabled", Val::Int(1)),
        ("names_visible", Val::Int(1)),
        ("lag_column", Val::Int(1)),
        ("primary_column", Val::Int(1)),
        ("distributed_column", Val::Int(1)),
        ("basic_column", Val::Int(1)),
        ("dtc_column", Val::Int(1)),
        ("database_failover_column", Val::Int(1)),
        ("cluster_column", Val::Int(1)),
        ("required_secondaries_column", Val::Int(1)),
        ("sequence_column", Val::Int(1)),
        ("seeding_column", Val::Int(1)),
        ("read_write_routing_column", Val::Int(1)),
    ])
}

fn ag_secondary(at: &str) -> NativeRow {
    NativeRow::of(&[
        ("group_id", Val::Text(ID.into())),
        ("group_database_id", Val::Text(ID.into())),
        ("replica_id", Val::Text(ID.into())),
        ("database_id", Val::Int(7)),
        ("database_name", Val::Text("shop".into())),
        ("native_name", Val::Text("secondary".into())),
        ("is_local", Val::Int(1)),
        ("is_primary", Val::Int(0)),
        ("state", Val::Int(0)),
        ("native_state", Val::Text("NOT SYNCHRONIZING".into())),
        ("mode", Val::Int(0)),
        ("native_mode", Val::Text("ASYNCHRONOUS_COMMIT".into())),
        ("is_suspended", Val::Int(1)),
        ("suspend_reason", Val::Int(2)),
        ("synchronization_health", Val::Int(0)),
        ("log_send_queue_kb", Val::Int(9_007_199_254_740_993)),
        ("redo_queue_kb", Val::Int(42)),
        ("log_send_rate_kb_per_second", Val::Null),
        ("redo_rate_kb_per_second", Val::Int(0)),
        ("secondary_lag_seconds", Val::Int(31)),
        ("is_commit_participant", Val::Int(0)),
        ("database_state", Val::Int(0)),
        ("native_database_state", Val::Text("ONLINE".into())),
        ("native_synchronization_health", Val::Text("NOT_HEALTHY".into())),
        ("native_suspend_reason", Val::Text("SUSPEND_FROM_REDO".into())),
        ("filestream_send_rate_kb_per_second", Val::Int(0)),
        ("low_water_mark_for_ghosts", Val::Null),
        ("recovery_lsn", Val::Text("9999999999999999999999999".into())),
        ("truncation_lsn", Val::Null),
        ("last_sent_lsn", Val::Text("9007199254740993".into())),
        ("last_received_lsn", Val::Null),
        ("last_hardened_lsn", Val::Text("0".into())),
        ("last_redone_lsn", Val::Text("42".into())),
        ("end_of_log_lsn", Val::Null),
        ("last_commit_lsn", Val::Text("41".into())),
        ("last_sent_without_offset", Val::Text("2020-01-01T01:00:00.003".into())),
        ("last_received_without_offset", Val::Null),
        ("last_hardened_without_offset", Val::Null),
        ("last_redone_without_offset", Val::Text("2020-01-01T01:00:01.007".into())),
        ("last_commit_without_offset", Val::Text("2020-01-01T01:00:00.000".into())),
        ("group_catalog_id", Val::Text(ID.into())),
        ("group_state_id", Val::Text(ID.into())),
        ("group_name", Val::Text("shop-group".into())),
        ("group_primary_replica", Val::Text("primary".into())),
        ("group_primary_recovery_health", Val::Int(1)),
        ("group_native_primary_recovery_health", Val::Text("ONLINE".into())),
        ("group_secondary_recovery_health", Val::Null),
        ("group_native_secondary_recovery_health", Val::Null),
        ("group_synchronization_health", Val::Int(1)),
        ("group_native_synchronization_health", Val::Text("PARTIALLY_HEALTHY".into())),
        ("group_failure_condition_level", Val::Int(3)),
        ("group_health_check_timeout_ms", Val::Int(30_000)),
        ("group_automated_backup_preference", Val::Int(2)),
        ("group_native_automated_backup_preference", Val::Text("SECONDARY".into())),
        ("group_is_distributed", Val::Int(0)),
        ("group_is_basic", Val::Int(0)),
        ("group_dtc_support", Val::Int(0)),
        ("group_database_failover", Val::Int(0)),
        ("group_cluster_type", Val::Int(0)),
        ("group_native_cluster_type", Val::Text("WSFC".into())),
        ("group_required_secondaries", Val::Int(0)),
        ("group_configuration_sequence", Val::Int(9_007_199_254_740_993)),
        ("replica_catalog_id", Val::Text(ID.into())),
        ("replica_state_id", Val::Text(ID.into())),
        ("replica_role", Val::Int(2)),
        ("replica_native_role", Val::Text("SECONDARY".into())),
        ("replica_operational_state", Val::Null),
        ("replica_native_operational_state", Val::Null),
        ("replica_connected_state", Val::Int(0)),
        ("replica_native_connected_state", Val::Text("DISCONNECTED".into())),
        ("replica_recovery_health", Val::Null),
        ("replica_native_recovery_health", Val::Null),
        ("replica_synchronization_health", Val::Int(0)),
        ("replica_native_synchronization_health", Val::Text("NOT_HEALTHY".into())),
        ("replica_last_connect_error_number", Val::Int(35206)),
        ("replica_last_connect_error_without_offset", Val::Text("2020-01-01T00:59:00.003".into())),
        ("replica_failover_mode", Val::Int(1)),
        ("replica_native_failover_mode", Val::Text("MANUAL".into())),
        ("replica_session_timeout_seconds", Val::Int(10)),
        ("replica_primary_role_allow_connections", Val::Int(2)),
        ("replica_native_primary_role_allow_connections", Val::Text("ALL".into())),
        ("replica_secondary_role_allow_connections", Val::Int(1)),
        ("replica_native_secondary_role_allow_connections", Val::Text("READ_ONLY".into())),
        ("replica_seeding_mode", Val::Int(1)),
        ("replica_native_seeding_mode", Val::Text("MANUAL".into())),
        ("replica_endpoint_url", Val::Text("TCP://native-replica.invalid:5022".into())),
        ("replica_read_only_routing_url", Val::Text("TCP://read-replica.invalid:1433".into())),
        ("replica_read_write_routing_url", Val::Null),
        ("replica_backup_priority", Val::Int(50)),
        ("replica_created_without_offset", Val::Text("2020-01-01T00:00:00.003".into())),
        ("replica_modified_without_offset", Val::Text("2020-01-01T00:30:00.003".into())),
        ("recovery_observed_at", Val::Text(at.into())),
    ])
}

fn redo_row(at: &str) -> NativeRow {
    NativeRow::of(&[
        ("observed_at", Val::Text(at.into())),
        ("selected_database_id", Val::Int(7)),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("redo_session_id", Val::Int(19)),
        ("redo_request_id", Val::Int(0)),
        ("redo_generation", Val::Text("2020-01-01T04:00:00.0030000".into())),
        ("redo_started", Val::Text("2020-01-01T05:58:00.0030000".into())),
        ("redo_command", Val::Text("DB STARTUP".into())),
        ("redo_wait_type", Val::Text("LCK_M_SCH_M".into())),
        ("redo_wait_ms", Val::Int(3)),
        ("redo_wait_resource", Val::Text("OBJECT: 7:42000:0".into())),
        ("redo_blocker", Val::Int(42)),
        ("reader_session_id", Val::Int(42)),
        ("reader_generation", Val::Text("2020-01-01T04:00:00.0030000".into())),
    ])
}

async fn recovery_request(statement: &str) -> CollectionRequest {
    let roster = culprit_portable_roster::builtin_roster();
    let owner =
        native::original_owner(instance_metadata(), instance_epoch(100), read_only_authority("2020-01-01T06:00:00Z"))
            .await;
    let (source, _) = culprit_core::telemetry::fixture::recorded::mssql_current_work_evidence_cases().remove(0);
    let (_, result) = source.observation.current_request_work_result().unwrap();
    let mut focus = *result.focus.clone().unwrap();
    focus.database_writable = Some(false);
    focus.target = owner.target.clone();
    focus.partition = owner.partition.clone();
    focus.epoch = owner.partition.native_epoch().map(str::to_owned);
    focus.original.key = ActivityKey {
        session: NativeActivityIdentity { id: "42".into(), generation: "2020-01-01T04:00:00.0030000".into() },
        request: Some(NativeActivityIdentity { id: "0".into(), generation: "2020-01-01T05:59:00.0030000".into() }),
        transaction: None,
    };
    focus.source = culprit_core::source_id::SESSIONS.into();
    focus.original.database = owner.target.database().map(|database| database.database.clone());
    focus.original_observed_at = "2020-01-01T05:59:59Z".into();
    let statement_identity = culprit_mssql_portable::Handle::from(statement)
        .identity("sys.dm_exec_requests.sql_handle")
        .qualified("statement_start_offset", "0")
        .qualified("statement_end_offset", "-1")
        .qualified("database_id", "7");
    focus.statement_identity = Some(statement_identity.clone());
    focus.original.statement_identity = Some(statement_identity);
    let parent = CollectionDescription {
        target: focus.target.clone(),
        partition: focus.partition.clone(),
        source: focus.source.clone(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            at: focus.original_observed_at.clone(),
            observed_from: focus.original_observed_at.clone(),
            observed_until: focus.original_observed_at.clone(),
            epoch: focus.epoch.clone(),
            database_writable: focus.database_writable,
            scope: culprit_model::MeasurementScope::Database,
            population: ActivityPopulation::DefaultDatabaseConnections,
            native_rows: 1,
            counted: Default::default(),
            observations: 1,
            coverage: StateSourceCoverage::collected(focus.source.clone(), 1),
        }),
    };
    let capture = CaptureIdentity {
        observation_id: "controlled-native-recovery-reader".into(),
        revision: Some(CaptureRevision {
            outbox_id: "controlled-native-recovery-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let row = ExportedRecord::new_in(
        &parent,
        &capture,
        TelemetryRecord::Activity(Box::new(focus.original.clone())),
        roster.require(&parent.target.engine()).unwrap(),
    )
    .unwrap();
    focus.parent =
        DiagnosticEvidenceRef::from_export(&parent, &digest(b"controlled-native-recovery-manifest"), &row, 0).unwrap();
    let context = NativeReadContext {
        target: focus.target.clone(),
        partition: focus.partition.clone(),
        database_writable: Some(false),
        observed_from: focus.original_observed_at.clone(),
        observed_until: focus.original_observed_at.clone(),
    };
    let request_focus = SourceReadFocus {
        basis: Box::new(focus.parent.clone()),
        target: focus.target.clone(),
        question: SourceReadQuestion::ReadableSecondaryRecovery,
        prerequisite: SourceReadPrerequisite::ObservedReadableSecondaryReader(
            culprit_protocol::secondary_recovery::SecondaryReader { request: Box::new(focus), seen: None },
        ),
    };
    let execution = SourceReadExecutionScope::from_context(request_focus.question, &context).unwrap();
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::SourceRead { focus: Box::new(request_focus), execution: Box::new(execution) },
        budget: capture_budgets::bounded("mssql.readable-secondary-recovery", &CollectionBudget::default()),
    }
}

fn recovery_replies(defect: Option<&str>) -> Vec<std::result::Result<Vec<NativeRow>, ScriptError>> {
    let mut replies = vec![
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![read_only_authority("2020-01-01T06:00:00Z")]),
        Ok(vec![selected_row("2020-01-01T06:00:00.1Z")]),
        Ok(vec![ag_layout()]),
        Ok(vec![ag_secondary("2020-01-01T06:00:00.2Z")]),
        Ok(vec![redo_row("2020-01-01T06:00:00.3Z")]),
        Ok(vec![ag_layout()]),
        Ok(vec![ag_secondary("2020-01-01T06:00:00.4Z")]),
        Ok(vec![redo_row("2020-01-01T06:00:00.5Z")]),
        Ok(vec![selected_row("2020-01-01T06:00:00.6Z")]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![read_only_authority("2020-01-01T06:00:01Z")]),
    ];
    if let Some(defect) = defect {
        let index = match defect {
            "ag-member" => 8,
            "final-role" => 13,
            _ => 9,
        };
        let rows = replies[index].as_mut().unwrap();
        let (name, value) = match defect {
            "reader-reuse" => ("reader_generation", Val::Text("2020-01-01T05:00:00.0030000".into())),
            "redo-reuse" => ("redo_generation", Val::Text("2020-01-01T05:00:00.0030000".into())),
            "different-wait" => ("redo_wait_type", Val::Text("PAGEIOLATCH_SH".into())),
            "ag-member" => ("replica_id", Val::Text("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE".into())),
            _ => ("updateability", Val::Text("READ_WRITE".into())),
        };
        rows[0] = replace(&rows[0], &[(name, value)]);
    }
    replies
}

async fn read_recovery(
    request: &CollectionRequest,
    defect: Option<&str>,
) -> culprit_model::error::Result<MssqlReadableSecondaryRecoveryPoint> {
    let (driver, trace) = scripted::provider("fixture.invalid", 1433, Some(1), recovery_replies(defect)).unwrap();
    let mut source = MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Ordinary(request)).unwrap();
    let described = source.describe().await;
    let point = match described {
        Ok(description) => {
            assert!(description.matches_request(request).is_ok());
            let CollectionRead::Page { records, next_cursor: None } =
                source.read_page(TelemetryStream::OperationalSamples, None).await?
            else {
                panic!("recovery page")
            };
            assert_eq!(records.len(), 1);
            let TelemetryRecord::Operational(observation) = &records[0] else { panic!("operational observation") };
            let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ReadableSecondaryRecovery(point))) =
                &observation.body
            else {
                panic!("readable secondary recovery point")
            };
            assert_eq!(source.finish().await?, SourceCompletion::Verified);
            assert_eq!(source.query_count(), 14);
            Ok((**point).clone())
        }
        Err(error) => Err(error),
    };
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    point
}

#[tokio::test]
async fn bound_recovery_point_exposes_native_blocking_readers_and_rejects_defects() {
    let request = recovery_request("AABB").await;
    let point = read_recovery(&request, None).await.unwrap();
    assert!(point.context.target.database().unwrap().incarnation.is_none());
    assert_eq!(point.native_blocking_readers().len(), 1);
    assert_eq!(point.native_blocking_readers()[0].session, point.focus.original.key.session);

    for defect in ["reader-reuse", "redo-reuse", "different-wait", "ag-member", "final-role"] {
        let result = read_recovery(&request, Some(defect)).await;
        match defect {
            "final-role" | "ag-member" => assert!(result.is_err(), "{defect}"),
            _ => {
                let point = result.unwrap();
                assert!(point.native_blocking_readers().is_empty(), "{defect}");
            }
        }
    }
}

#[tokio::test]
async fn a_recovery_reader_cannot_relabel_the_selected_statement_with_another_valid_receipt() {
    let selected = recovery_request("AABB").await;
    let other = recovery_request("CCDD").await;
    let (question, _) = RecoveryRequest::prepare(&selected).unwrap();
    let (_, binding) = RecoveryRequest::prepare(&other).unwrap();
    let read = DECLARED.iter().find(|read| read.id == "mssql.readable-secondary-recovery").unwrap();
    let (driver, trace) = scripted::provider("fixture.invalid", 1433, Some(1), recovery_replies(None)).unwrap();
    let reader = driver.open_declared(read, question, &selected.budget, None).unwrap();
    let mut source = culprit_read::FrozenSource::from_binding(reader, binding).unwrap();
    let described = source.describe().await;
    assert_eq!(source.query_count(), 14);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    assert!(described.is_err());
}

#[tokio::test]
async fn a_readable_secondary_cannot_run_a_reader_on_a_different_local_epoch() {
    let mut request = recovery_request("AABB").await;
    RecoveryRequest::prepare(&request).unwrap();
    let CollectionSelection::SourceRead { execution, .. } = &mut request.selection else { panic!() };
    let SourceReadExecutionScope::Local(scope) = execution.as_mut() else { panic!() };
    let culprit_protocol::SourcePartition::InstanceLocal { epoch, .. } = &mut scope.partition else { panic!() };
    *epoch = Some(digest(b"unrelated secondary incarnation"));
    assert!(scope.is_valid());
    assert!(RecoveryRequest::prepare(&request).is_err());
}

#[tokio::test]
async fn recovery_focus_and_execution_validate_mssql_sessions_statement_identity_and_read_only_scope() {
    use culprit_model::error_detail::CollectionStop;
    let original = recovery_request("AABB").await;
    RecoveryRequest::prepare(&original).unwrap();
    for defect in ["participant", "engine", "source", "statement", "question", "role", "target"] {
        let mut selected = original.clone();
        let CollectionSelection::SourceRead { focus, execution } = &mut selected.selection else { panic!() };
        let SourceReadExecutionScope::Local(scope) = execution.as_mut() else { panic!() };
        let SourceReadPrerequisite::ObservedReadableSecondaryReader(
            culprit_protocol::secondary_recovery::SecondaryReader { request, .. },
        ) = &mut focus.prerequisite
        else {
            panic!()
        };
        match defect {
            "participant" => request.original.key.request = None,
            "engine" => {
                request.target = CollectionTarget::Database(culprit_model::DatabaseIdentity::server(
                    culprit_model::EngineId::from_static("other-engine"),
                    "app",
                    "fixture.invalid",
                    5432,
                    None,
                ))
            }
            "source" => request.source = "other-source".into(),
            "statement" => {
                request.statement_identity = Some(NativeIdentity::new("not-a-handle"));
                request.original.statement_identity = request.statement_identity.clone();
            }
            "question" => {
                focus.question =
                    SourceReadQuestion::Mssql(culprit_mssql_portable::capture::MssqlQuestion::WorkerStarvation)
            }
            "role" => scope.database_writable = Some(true),
            "target" => scope.target.database = "unrelated".into(),
            _ => unreachable!(),
        }
        let Err(refusal) = RecoveryRequest::prepare(&selected) else { panic!("accepted {defect}") };
        assert_eq!(CollectionStop::from_error(&refusal), CollectionStop::InvalidPage, "{defect}");
    }
}
