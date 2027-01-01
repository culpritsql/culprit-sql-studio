//! Composed SQL Server readable-secondary-recovery tests driven through the installed SQL Server binding.

use super::*;
use crate::mssql::{EngineFact, MssqlFact};
use culprit_model::{
    CaptureIdentity, CaptureRevision, coverage::SourceState, error_detail::CollectionStop, plan::digest,
};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, DiagnosticEvidenceRef, NativeReadContext, SourcePartition, SourceShutdown,
    TelemetryStream,
};

const AG_ID: &str = "11111111-2222-3333-4444-555555555555";

fn authority(at: &str, role: Option<&str>) -> NativeRow {
    replace(
        &database_context(3),
        &[
            ("incarnation", Val::Null),
            ("physical_incarnation", Val::Null),
            ("replica_id", Val::Null),
            ("observed_at", Val::Text(at.into())),
            ("updateability", role.map(|value| Val::Text(value.into())).unwrap_or(Val::Null)),
        ],
    )
}

fn readonly_activity_row() -> NativeRow {
    replace(
        &activity_metadata_row(42),
        &[
            ("edition", Val::Int(3)),
            ("major", Val::Int(16)),
            ("incarnation", Val::Null),
            ("physical_incarnation", Val::Null),
            ("replica_id", Val::Null),
            ("updateability", Val::Text("READ_ONLY".into())),
            ("observed_at", Val::Text("2020-01-01T05:59:59Z".into())),
            ("session_generation", Val::Text("2020-01-01T04:00:00.0030000".into())),
            ("request_generation", Val::Text("2020-01-01T05:59:00.0030000".into())),
            ("sql_handle", Val::Text("AABB".into())),
            ("statement_start", Val::Int(0)),
            ("statement_end", Val::Int(-1)),
            ("request_database_id", Val::Int(7)),
            ("blocking_session_id", Val::Int(0)),
            ("blocker_generation", Val::Null),
        ],
    )
}

fn selected(at: &str) -> NativeRow {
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
        ("checked_plan_hash", Val::Text("0123456789ABCDEF".into())),
        ("checked_wait_type", Val::Null),
        ("checked_wait_resource", Val::Null),
        ("work_database_id", Val::Int(7)),
        ("work_database_name", Val::Text("shop".into())),
        ("work_elapsed_ms", Val::Int(60000)),
        ("work_cpu_ms", Val::Int(3200)),
        ("work_reads", Val::Int(9_007_199_254_740_993)),
        ("work_writes", Val::Int(0)),
        ("work_logical_reads", Val::Null),
        ("work_rows_returned", Val::Int(42)),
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

fn ag_row(at: &str) -> NativeRow {
    NativeRow::of(&[
        ("group_id", Val::Text(AG_ID.into())),
        ("group_database_id", Val::Text(AG_ID.into())),
        ("replica_id", Val::Text(AG_ID.into())),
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
        ("group_catalog_id", Val::Text(AG_ID.into())),
        ("group_state_id", Val::Text(AG_ID.into())),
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
        ("replica_catalog_id", Val::Text(AG_ID.into())),
        ("replica_state_id", Val::Text(AG_ID.into())),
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

fn recovery_replies() -> Replies {
    vec![
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:00Z", Some("READ_ONLY"))]),
        Ok(vec![selected("2020-01-01T06:00:00.1Z")]),
        Ok(vec![ag_layout()]),
        Ok(vec![ag_row("2020-01-01T06:00:00.2Z")]),
        Ok(vec![redo_row("2020-01-01T06:00:00.3Z")]),
        Ok(vec![ag_layout()]),
        Ok(vec![ag_row("2020-01-01T06:00:00.4Z")]),
        Ok(vec![redo_row("2020-01-01T06:00:00.5Z")]),
        Ok(vec![selected("2020-01-01T06:00:00.6Z")]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:01Z", Some("READ_ONLY"))]),
    ]
}

async fn request() -> CollectionRequest {
    let baseline = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget::default(),
    };
    let metadata_at_original =
        replace(&instance_metadata(), &[("observed_at", Val::Text("2020-01-01T05:59:59Z".into()))]);
    let (mut src, _) = source(
        vec![
            Ok(vec![metadata_at_original.clone()]),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![authority("2020-01-01T05:59:59Z", Some("READ_ONLY"))]),
            Ok(vec![readonly_activity_row()]),
            Ok(vec![metadata_at_original]),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![authority("2020-01-01T05:59:59Z", Some("READ_ONLY"))]),
        ],
        &baseline,
        Some(1),
    );
    let description = src.describe().await.unwrap();
    let records = drain_stream(src.as_mut(), TelemetryStream::ActivityObservations).await;
    assert_eq!(records.len(), 1);
    assert_eq!(src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);
    let capture = CaptureIdentity {
        observation_id: "readable-secondary-original".into(),
        revision: Some(CaptureRevision {
            outbox_id: "readable-secondary-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let roster = culprit_portable_roster::builtin_roster();
    let exported = ExportedRecord::new_in(
        &description,
        &capture,
        records.into_iter().next().unwrap(),
        roster.require(&description.target.engine()).unwrap(),
    )
    .unwrap();
    let parent =
        DiagnosticEvidenceRef::from_export(&description, &digest(b"readable-secondary-manifest"), &exported, 0)
            .unwrap();
    let TelemetryRecord::Activity(original) = exported.record else { panic!("expected activity observation") };
    let activity = description.observation.activity().unwrap();
    let activity_focus = ActivityRequestFocus {
        parent: parent.clone(),
        target: description.target.clone(),
        partition: description.partition.clone(),
        database_writable: activity.database_writable,
        source: description.source.clone(),
        epoch: activity.epoch.clone(),
        original_observed_at: activity.at.clone(),
        statement_identity: original.statement_identity.clone(),
        original: *original,
    };
    assert!(activity_focus.matches_parent(&description, &activity_focus.original, &activity_focus.parent));
    let context = NativeReadContext {
        target: activity_focus.target.clone(),
        partition: activity_focus.partition.clone(),
        database_writable: Some(false),
        observed_from: activity_focus.original_observed_at.clone(),
        observed_until: activity_focus.original_observed_at.clone(),
    };
    let focus = SourceReadFocus {
        basis: Box::new(parent),
        target: activity_focus.target.clone(),
        question: SourceReadQuestion::ReadableSecondaryRecovery,
        prerequisite: SourceReadPrerequisite::ObservedReadableSecondaryReader(
            culprit_protocol::secondary_recovery::SecondaryReader { request: Box::new(activity_focus), seen: None },
        ),
    };
    let execution = SourceReadExecutionScope::from_context(focus.question, &context).unwrap();
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) },
        budget: CollectionBudget::default(),
    }
}

pub(super) async fn question() -> (&'static str, CollectionRequest, Replies) {
    ("mssql.readable-secondary-recovery", request().await, recovery_replies())
}

#[tokio::test]
async fn frozen_redo_source_pages_and_finishes_the_exact_original_native_context_once() {
    let req = request().await;
    let (mut source, trace) = source(recovery_replies(), &req, Some(1));
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&req).is_ok());
    assert!(description.target.database().unwrap().incarnation.is_none());
    assert_eq!(description.observation.snapshot().unwrap().coverage_state().unwrap(), SourceState::Partial);
    let CollectionRead::Page { records, next_cursor: None } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("expected single recovery record page")
    };
    assert_eq!(records.len(), 1);
    let exported = export_roundtrip(&description, "recovery-export", records[0].clone());
    assert!(matches!(
        exported.record,
        TelemetryRecord::Operational(Observation {
            body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ReadableSecondaryRecovery(_))),
            ..
        })
    ));
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 14, "the existing production owner separately pays SET");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
}

#[tokio::test]
async fn strict_caller_fourteen_cannot_skip_final_native_authority_and_the_recipe_is_never_measured() {
    let mut req = request().await;
    assert!(SourceReadQuestion::ReadableSecondaryRecovery.selector().matches(&req));
    req.budget.max_queries = 14;
    let (mut source, trace) = source(recovery_replies(), &req, Some(1));
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), 13);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
}

#[tokio::test]
async fn unknown_role_member_or_foreign_execution_scope_is_refused_before_reader_work() {
    for defect in ["role", "member", "execution"] {
        let mut req = request().await;
        let CollectionSelection::SourceRead { focus, execution } = &mut req.selection else { panic!() };
        let SourceReadPrerequisite::ObservedReadableSecondaryReader(
            culprit_protocol::secondary_recovery::SecondaryReader { request: original, .. },
        ) = &mut focus.prerequisite
        else {
            panic!()
        };
        match defect {
            "role" => original.database_writable = None,
            "member" => original.partition = SourcePartition::Target,
            _ => {
                let SourceReadExecutionScope::Local(scope) = execution.as_mut() else { panic!() };
                scope.database_writable = Some(true);
            }
        }
        let (driver, trace) = scripted::provider("fixture.invalid", 1433, Some(1), vec![]).unwrap();
        assert!(MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Ordinary(&req)).is_err(), "{defect}");
        assert!(trace.calls().is_empty());
        assert_eq!(trace.close_count(), 0);
    }
}
