//! Native activity and live reading builders for Workspace-owned binding and presentation tests.
use crate::{
    activity::{ActivityReader, IdentityDetail, ReadOptions, database_context, fixture_metadata},
    instance::test_support::{epoch, metadata as instance_metadata},
    live::collect_native_from,
    local_source::Context,
    read::{ReadError, ReadResult},
    resources::test_support::{FakeRead, replace},
    value::{Rec, Val},
};
use culprit_model::{ActivityKey, DatabaseIdentity, Error, ErrorCode, NativeActivityIdentity, NativeIdentity, Result};
use culprit_mssql_knowledge::{activity::live::LiveReading, replication::recovery::RecoveryRead};
use culprit_protocol::{
    CollectionBudget, CollectionTarget, LocalResourceReadScope, NativeReadContext, SessionActionTarget, SourceShutdown,
    request_work::{NativeRequestOrigin, RequestOrigin},
};

fn activity_reader(replies: Vec<ReadResult<Vec<Rec>>>) -> ActivityReader<FakeRead> {
    ActivityReader::new(
        FakeRead::new(replies),
        ReadOptions { budget: CollectionBudget::default(), identity: IdentityDetail::Endpoint },
        "fixture.invalid".into(),
        1433,
    )
}

fn live_platform() -> Rec {
    replace(&instance_metadata(), &[("edition", Val::Int(5)), ("machine_name", Val::Null), ("process_id", Val::Null)])
}

fn live_authority(row: &Rec) -> Rec {
    let mut columns: Vec<_> = row.columns().map(|(name, value)| (name, value.clone())).collect();
    columns.extend([
        ("selected_database_id", Val::Int(7)),
        ("catalog_database_id", Val::Int(7)),
        ("catalog_database_name", Val::Text(crate::read::text(row, "database_name").unwrap())),
        ("database_created_without_offset", Val::Text("2019-01-01T00:00:00".into())),
        ("database_file_guid", Val::Text("11111111-2222-3333-4444-555555555555".into())),
        ("database_file_create_lsn", Val::Null),
        ("database_guid", Val::Null),
        ("recovery_fork_guid", Val::Null),
        ("local_process_id", Val::Int(4242)),
        ("local_started_ticks", Val::Int(100)),
        ("local_now_ticks", Val::Int(1_000)),
    ]);
    Rec::of(&columns)
}

fn details_row(id: i64, sql: &str) -> Rec {
    Rec::of(&[
        ("session_id", Val::Int(id)),
        ("session_generation", Val::Text("2020-01-01T07:00:00.1533333".into())),
        ("request_id", Val::Int(0)),
        ("request_generation", Val::Text("2020-01-01T07:58:00.3066667".into())),
        ("matched", Val::Int(1)),
        ("encrypted", Val::Bool(false)),
        ("source_bytes", Val::Int((sql.encode_utf16().count() * 2) as i64)),
        ("payload", Val::Text(sql.into())),
    ])
}

pub async fn live_expected_target() -> SessionActionTarget {
    let authority_row = live_authority(&fixture_metadata::metadata(0));
    let mut io = FakeRead::new(vec![Ok(vec![live_platform()]), Ok(vec![authority_row])]).with_generation(1);
    let authority = Context::read(&mut io, "fixture.invalid", 1433).await.unwrap();
    let row = fixture_metadata::metadata(42);
    let time = |name| crate::sql_time::native_time(&crate::read::text(&row, name).unwrap()).unwrap();
    SessionActionTarget {
        context: authority.completed(&authority).unwrap(),
        activity: ActivityKey {
            session: NativeActivityIdentity { id: "42".into(), generation: time("session_generation") },
            request: Some(NativeActivityIdentity { id: "0".into(), generation: time("request_generation") }),
            transaction: None,
        },
        statement: None,
    }
}

pub async fn live_production_reading() -> (LiveReading, DatabaseIdentity) {
    let mut reader = activity_reader(vec![
        Ok(vec![fixture_metadata::metadata(42)]),
        Ok(vec![details_row(42, "SELECT original_statement")]),
    ]);
    let out = collect_native_from(&mut reader, false).await.unwrap();
    assert_eq!(reader.query_count(), 2);
    out
}

pub async fn live_nonproduction_reading() -> (LiveReading, DatabaseIdentity) {
    let authority = live_authority(&fixture_metadata::metadata(0));
    let mut reader = activity_reader(vec![
        Ok(vec![live_platform()]),
        Ok(vec![authority.clone()]),
        Ok(vec![fixture_metadata::metadata(42)]),
        Ok(vec![details_row(42, "SELECT original_statement")]),
        Ok(vec![authority]),
    ]);
    let out = collect_native_from(&mut reader, true).await.unwrap();
    assert_eq!(reader.query_count(), 5);
    out
}

pub async fn live_missing_or_denied_authority_reading(denied: bool) -> (LiveReading, DatabaseIdentity) {
    let authority = live_authority(&fixture_metadata::metadata(0));
    let unknown = replace(&authority, &[("replica_id", Val::Null)]);
    let mut replies = if denied {
        vec![Err(ReadError::Source(Error::new(ErrorCode::PermissionDenied, "fixture")))]
    } else {
        vec![Ok(vec![live_platform()]), Ok(vec![unknown.clone()])]
    };
    let frame = replace(
        &fixture_metadata::metadata(42),
        &[("replica_id", if denied { Val::Text("91487244-730d-4b83-8e49-d482241c7288".into()) } else { Val::Null })],
    );
    replies.extend([Ok(vec![frame]), Ok(vec![details_row(42, "SELECT original_statement")])]);
    if !denied {
        replies.push(Ok(vec![unknown]));
    }
    let mut reader = activity_reader(replies);
    collect_native_from(&mut reader, true).await.unwrap()
}

pub async fn live_foreign_database_reading() -> (LiveReading, DatabaseIdentity) {
    let authority = live_authority(&fixture_metadata::metadata(0));
    let foreign = replace(
        &fixture_metadata::metadata(42),
        &[("session_database", Val::Text("other_database".into())), ("scope_basis", Val::Int(5))],
    );
    let mut reader = activity_reader(vec![
        Ok(vec![live_platform()]),
        Ok(vec![authority.clone()]),
        Ok(vec![foreign]),
        Ok(vec![details_row(42, "SELECT foreign_context")]),
        Ok(vec![authority]),
    ]);
    collect_native_from(&mut reader, true).await.unwrap()
}

pub async fn readable_secondary_recovery_read(defect: Option<&str>) -> Result<(RecoveryRead, NativeRequestOrigin)> {
    const ID: &str = "11111111-2222-3333-4444-555555555555";
    let authority = |at: &str| {
        replace(
            &database_context::fixture::row(3),
            &[("observed_at", Val::Text(at.into())), ("updateability", Val::Text("READ_ONLY".into()))],
        )
    };
    let mut init_io = FakeRead::new(vec![
        Ok(vec![instance_metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:00Z")]),
    ])
    .with_generation(1);
    let owner = Context::read(&mut init_io, "fixture.invalid", 1433).await.unwrap();
    let partition = owner.source_partition().unwrap();
    let target: CollectionTarget = owner.activity.database.into();
    let read_context = NativeReadContext {
        target: target.clone(),
        partition: partition.clone(),
        database_writable: Some(false),
        observed_from: "2020-01-01T05:59:59Z".into(),
        observed_until: "2020-01-01T05:59:59Z".into(),
    };
    let actor = ActivityKey {
        session: NativeActivityIdentity { id: "42".into(), generation: "2020-01-01T04:00:00.0030000".into() },
        request: Some(NativeActivityIdentity { id: "0".into(), generation: "2020-01-01T05:59:00.0030000".into() }),
        transaction: None,
    };
    let mut statement_identity = NativeIdentity::new("AABB");
    statement_identity.qualifiers.insert("begin".into(), "0".into());
    statement_identity.qualifiers.insert("end".into(), "-1".into());
    statement_identity.qualifiers.insert("database_id".into(), "7".into());
    let origin = RequestOrigin {
        target: &target,
        partition: &partition,
        database_writable: Some(false),
        observed_at: "2020-01-01T05:59:59Z",
        actor: &actor,
        statement_identity: &statement_identity,
    }
    .into_owned();
    let scope = LocalResourceReadScope::from_context(&read_context).unwrap();

    let selected = |at: &str| {
        Rec::of(&[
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
            ("work_elapsed_ms", Val::Int(250)),
            ("work_cpu_ms", Val::Int(120)),
            ("work_reads", Val::Int(10)),
            ("work_writes", Val::Int(0)),
            ("work_logical_reads", Val::Int(500)),
            ("work_rows_returned", Val::Int(25)),
        ])
    };
    let layout = || {
        Rec::of(&[
            ("hadr_enabled", Val::Int(1)),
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
    };
    let ag = |at: &str| {
        Rec::of(&[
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
    };
    let redo = |at: &str| {
        Rec::of(&[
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
    };
    let mut replies = vec![
        Ok(vec![instance_metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:00Z")]),
        Ok(vec![selected("2020-01-01T06:00:00.1Z")]),
        Ok(vec![layout()]),
        Ok(vec![ag("2020-01-01T06:00:00.2Z")]),
        Ok(vec![redo("2020-01-01T06:00:00.3Z")]),
        Ok(vec![layout()]),
        Ok(vec![ag("2020-01-01T06:00:00.4Z")]),
        Ok(vec![redo("2020-01-01T06:00:00.5Z")]),
        Ok(vec![selected("2020-01-01T06:00:00.6Z")]),
        Ok(vec![instance_metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:01Z")]),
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
    let mut reader = ActivityReader::new(
        FakeRead::new(replies).with_generation(1),
        ReadOptions { budget: CollectionBudget::default(), identity: IdentityDetail::Endpoint },
        "fixture.invalid".into(),
        1433,
    );
    let read = reader.read_readable_secondary_recovery(origin.as_origin(), &scope, None).await;
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    read.map(|read| (read, origin))
}
