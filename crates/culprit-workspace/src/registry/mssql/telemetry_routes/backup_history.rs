//! Composed SQL Server backup-history tests driven through the installed SQL Server binding.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;

use super::*;
use culprit_core::facts::{EngineFact, MssqlFact};
use culprit_model::{
    coverage::SourceState,
    error::{Error, ErrorCode},
    error_detail::CollectionStop,
};
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};

const DATABASE: &str = "10000000-0000-0000-0000-000000000001";
const FORK: &str = "30000000-0000-0000-0000-000000000003";
const PHYSICAL: &str = "40000000-0000-0000-0000-000000000004";
const FILE: &str = "50000000-0000-0000-0000-000000000005";

fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::BackupHistory,
        ))),
        budget: CollectionBudget { page_rows: 1, ..Default::default() },
    }
}

fn platform(edition: i64, at: &str) -> NativeRow {
    replace(&instance_metadata(), &[("edition", Val::Int(edition)), ("observed_at", Val::Text(at.into()))])
}

fn local(edition: i64, at: &str) -> NativeRow {
    replace(
        &database_context(edition),
        &[
            ("database_guid", Val::Text(DATABASE.into())),
            ("recovery_fork_guid", Val::Text(FORK.into())),
            ("database_file_guid", Val::Text(FILE.into())),
            ("observed_at", Val::Text(at.into())),
        ],
    )
}

fn azure_authority() -> NativeRow {
    NativeRow::of(&[
        ("database_name", Val::Text("shop".into())),
        ("incarnation", Val::Text(DATABASE.into())),
        ("physical_incarnation", Val::Text(PHYSICAL.into())),
        ("updateability", Val::Text("READ_WRITE".into())),
    ])
}

fn authority_replies(edition: i64, at: &str) -> Replies {
    if edition == 5 {
        vec![Ok(vec![platform(5, at)]), Ok(vec![azure_authority()])]
    } else {
        vec![
            Ok(vec![platform(edition, at)]),
            Ok(vec![platform(edition, at)]),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![local(edition, at)]),
        ]
    }
}

fn metadata_row(edition: i64, at: &str) -> NativeRow {
    NativeRow::of(&[
        ("database_id", Val::Int(7)),
        ("database_name", Val::Text("shop".into())),
        ("engine_edition", Val::Int(edition)),
        ("major", Val::Text("16".into())),
        ("database_edition", Val::Text("General Purpose".into())),
        ("replica_id", Val::Null),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("observed_at", Val::Text(at.into())),
        ("layout_available", Val::Int(1)),
    ])
}

fn msdb_row() -> NativeRow {
    NativeRow::of(&[
        ("selected_database_id", Val::Int(7)),
        ("selected_database_name", Val::Text("shop".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("observed_at", Val::Text("2020-01-01T06:00:00.5Z".into())),
        ("selected_database_guid", Val::Text(DATABASE.to_uppercase())),
        ("selected_recovery_fork_guid", Val::Text(FORK.to_uppercase())),
        ("backup_set_id", Val::Int(1)),
        ("backup_set_uuid", Val::Text("20000000-0000-0000-0000-000000000002".into())),
        ("database_guid", Val::Text(DATABASE.into())),
        ("database_name", Val::Text("shop".into())),
        ("family_guid", Val::Null),
        ("first_recovery_fork_guid", Val::Null),
        ("last_recovery_fork_guid", Val::Null),
        ("started_without_offset", Val::Text("2019-12-31T21:00:00.123".into())),
        ("finished_without_offset", Val::Null),
        ("time_zone", Val::Int(127)),
        ("backup_type", Val::Text("D".into())),
        ("size_bytes", Val::Text("18446744073709551616".into())),
        ("compressed_size_bytes", Val::Null),
        ("user_name", Val::Text("historical-user".into())),
        ("server_name", Val::Null),
        ("machine_name", Val::Null),
        ("software_vendor_id", Val::Int(4608)),
        ("software_major_version", Val::Int(16)),
        ("software_minor_version", Val::Int(0)),
        ("software_build_version", Val::Int(4325)),
        ("first_lsn", Val::Text("9999999999999999999999999".into())),
        ("last_lsn", Val::Null),
        ("checkpoint_lsn", Val::Null),
        ("database_backup_lsn", Val::Null),
        ("differential_base_lsn", Val::Null),
        ("fork_point_lsn", Val::Null),
        ("is_copy_only", Val::Int(1)),
        ("is_snapshot", Val::Null),
        ("has_backup_checksums", Val::Int(0)),
        ("is_damaged", Val::Null),
        ("begins_log_chain", Val::Null),
        ("has_incomplete_metadata", Val::Null),
    ])
}

fn azure_row() -> NativeRow {
    NativeRow::of(&[
        ("selected_database_id", Val::Int(7)),
        ("selected_database_name", Val::Text("shop".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("observed_at", Val::Text("2020-01-01T06:00:00.5Z".into())),
        ("native_identity_rows", Val::Int(1)),
        ("incarnation", Val::Text(DATABASE.into())),
        ("physical_incarnation", Val::Text(PHYSICAL.into())),
        ("engine_edition", Val::Int(5)),
        ("database_name", Val::Text("shop".into())),
        ("backup_file_id", Val::Text("20000000-0000-0000-0000-000000000002".into())),
        ("logical_database_id", Val::Text(DATABASE.into())),
        ("physical_database_name", Val::Text("native-physical".into())),
        ("logical_server_name", Val::Text("native-server".into())),
        ("logical_database_name", Val::Text("historical-db-name".into())),
        ("started_without_offset", Val::Text("2019-12-31T21:00:00.1234567".into())),
        ("finished_without_offset", Val::Text("2019-12-31T21:01:00.7654321".into())),
        ("backup_type", Val::Text("I".into())),
        ("in_retention", Val::Int(0)),
    ])
}

fn admission(edition: i64) -> NativeRow {
    if edition != 5 {
        return replace(&instance_pressure(), &[("observed_at", Val::Text("2020-01-01T06:00:00Z".into()))]);
    }
    NativeRow::of(&[
        ("sample_at", Val::Text("2020-01-01T05:59:59Z".into())),
        ("engine_edition", Val::Int(5)),
        ("database_edition", Val::Text("General Purpose".into())),
        ("replica_id", Val::Null),
        ("replica_role", Val::Int(0)),
        ("avg_cpu_percent", Val::Float(0.0)),
        ("avg_data_io_percent", Val::Float(0.0)),
        ("avg_log_write_percent", Val::Float(0.0)),
        ("avg_memory_usage_percent", Val::Null),
        ("max_worker_percent", Val::Float(0.0)),
        ("max_session_percent", Val::Float(30.0)),
        ("xtp_storage_percent", Val::Float(0.0)),
        ("avg_instance_cpu_percent", Val::Float(0.0)),
        ("avg_instance_memory_percent", Val::Float(40.0)),
        ("cpu_limit", Val::Float(10.0)),
        ("dtu_limit", Val::Null),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
    ])
}

fn replies(edition: i64, records: Vec<NativeRow>) -> Replies {
    let mut rows = authority_replies(edition, "2020-01-01T06:00:00Z");
    rows.extend([
        Ok(vec![metadata_row(edition, "2020-01-01T06:00:00Z")]),
        Ok(vec![admission(edition)]),
        Ok(records),
        Ok(vec![metadata_row(edition, "2020-01-01T06:00:01Z")]),
    ]);
    if edition == 5 {
        rows.extend(authority_replies(edition, "2020-01-01T06:00:02Z"));
    } else {
        rows.extend([
            Ok(vec![platform(edition, "2020-01-01T06:00:02Z")]),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![local(edition, "2020-01-01T06:00:02Z")]),
        ]);
    }
    rows.push(Ok(vec![metadata_row(edition, "2020-01-01T06:00:02Z")]));
    rows
}

#[tokio::test]
async fn azure_boxed_and_mi_sources_use_the_original_authority_exact_paid_profiles_and_single_close() {
    for edition in [3, 5, 8] {
        let (mut source, trace) =
            source(replies(edition, vec![if edition == 5 { azure_row() } else { msdb_row() }]), &request(), Some(1));
        let description = source.describe().await.unwrap();
        let context = backup_history_context(&description).unwrap();
        assert_eq!(
            description.target.database().unwrap().incarnation.as_deref(),
            if edition == 5 { Some(DATABASE) } else { None }
        );
        assert_eq!(context.has_qualified_local_owner(), edition != 5);
        assert_eq!(description.observation.snapshot().unwrap().sources[0].state, SourceState::Partial);
        let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
        assert_eq!(rows.len(), 1);
        export_roundtrip(&description, "original-backups", rows[0].clone());
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), if edition == 5 { 9 } else { 12 });
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
        let sql = trace_sql(&trace);
        assert_eq!(
            sql.iter()
                .filter(|sql| sql.contains(if edition == 5 {
                    "FROM sys.dm_database_backups b"
                } else {
                    "FROM msdb.dbo.backupset b"
                }))
                .count(),
            1
        );
        if edition != 5 {
            assert!(sql.iter().all(|sql| !sql.contains("sys.dm_user_db_resource_governance")));
        }
    }
}

#[tokio::test]
async fn empty_is_qualified_retained_history_and_permission_denial_is_unavailable_not_zero() {
    for denied in [false, true] {
        let mut rows = replies(3, vec![]);
        if denied {
            rows[6] = Err(ScriptError::Source(Error::new(ErrorCode::PermissionDenied, "denied")));
        }
        let (mut source, trace) = source(rows, &request(), Some(1));
        let description = source.describe().await.unwrap();
        let native = description.observation.snapshot().unwrap();
        assert_eq!(native.records, 0);
        assert!(!native.sources[0].complete_scope);
        assert_eq!(native.sources[0].state, if denied { SourceState::Unavailable } else { SourceState::Partial });
        assert_eq!(native.sources[0].error_code, denied.then_some(ErrorCode::PermissionDenied));
        assert!(drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await.is_empty());
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), 12);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }
}

#[tokio::test]
async fn hyperscale_and_unknown_deployment_never_query_a_false_empty_population() {
    for tier in [Some("Hyperscale"), Some("future-tier"), None] {
        let mut rows = replies(5, vec![]);
        rows.remove(4).expect("the omitted boxed authority reply must be valid");
        rows.remove(3).expect("the omitted boxed authority reply must be valid");
        for index in [2, 3, 6] {
            let row = metadata_row(
                5,
                if index == 2 {
                    "2020-01-01T06:00:00Z"
                } else if index == 3 {
                    "2020-01-01T06:00:01Z"
                } else {
                    "2020-01-01T06:00:02Z"
                },
            );
            rows[index] = Ok(vec![replace(
                &row,
                &[("database_edition", tier.map(|tier| Val::Text(tier.into())).unwrap_or(Val::Null))],
            )]);
        }
        let (mut source, trace) = source(rows, &request(), Some(1));
        let description = source.describe().await.unwrap();
        let SourceObservation::Snapshot {
            snapshot,
            header: None,
            scope: Some(EngineFact::Mssql(MssqlFact::BackupHistoryScope { scope, .. })),
        } = &description.observation
        else {
            unreachable!()
        };
        assert_eq!(scope.hyperscale, if tier == Some("Hyperscale") { Some(true) } else { None });
        assert_eq!(snapshot.sources[0].state, SourceState::Unavailable);
        assert!(drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await.is_empty());
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), 7);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert!(trace_sql(&trace).iter().all(|sql| !sql.contains("FROM sys.dm_database_backups b")));
    }
}

#[tokio::test]
async fn caller_row_limit_keeps_one_bounded_prefix_after_validating_the_native_lookahead() {
    let second = replace(
        &msdb_row(),
        &[
            ("backup_set_id", Val::Int(2)),
            ("backup_set_uuid", Val::Text("60000000-0000-0000-0000-000000000006".into())),
        ],
    );
    let mut limited = request();
    limited.budget.max_snapshot_rows = 1;
    let (mut source, _) = source(replies(3, vec![msdb_row(), second.clone()]), &limited, Some(1));
    let description = source.describe().await.unwrap();
    let coverage = &description.observation.snapshot().unwrap().sources[0];
    assert_eq!(coverage.records, 1);
    assert_eq!(coverage.stopped, Some(CollectionStop::RowLimit));
    assert_eq!(drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await.len(), 1);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    let _ = source.close().await;
    let foreign = replace(&second, &[("database_guid", Val::Text(PHYSICAL.into()))]);
    let (mut source, _) = self::source(replies(3, vec![msdb_row(), foreign]), &limited, Some(1));
    assert!(source.describe().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn frame_role_or_database_drift_cannot_be_repaired_by_the_same_final_authority() {
    for (field, value) in [
        ("selected_database_id", Val::Int(8)),
        ("selected_database_guid", Val::Text(PHYSICAL.into())),
        ("selected_recovery_fork_guid", Val::Text(PHYSICAL.into())),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("updateability", Val::Null),
    ] {
        let mut rows = replies(3, vec![]);
        rows[6] = Ok(vec![replace(&msdb_row(), &[(field, value)])]);
        let (mut source, trace) = source(rows, &request(), Some(1));
        assert!(source.describe().await.is_err(), "{field}");
        assert_eq!(source.query_count(), 7);
        assert_eq!(trace.calls().len(), 7);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn final_recreation_process_role_socket_or_metadata_changes_withhold_verified_completion() {
    for change in ["guid", "fork", "file", "role", "process", "metadata", "clock", "socket"] {
        let mut rows = replies(3, vec![msdb_row()]);
        match change {
            "process" => rows[9] = Ok(vec![instance_epoch(101)]),
            "metadata" => {
                rows[11] =
                    Ok(vec![replace(&metadata_row(3, "2020-01-01T06:00:02Z"), &[("layout_available", Val::Int(0))])]);
            }
            "clock" => rows[10] = Ok(vec![local(3, "2019-01-01T06:00:02Z")]),
            "socket" => {}
            _ => {
                let field = match change {
                    "guid" => "database_guid",
                    "fork" => "recovery_fork_guid",
                    "file" => "database_file_guid",
                    _ => "updateability",
                };
                rows[10] = Ok(vec![replace(
                    &local(3, "2020-01-01T06:00:02Z"),
                    &[(field, Val::Text(if change == "role" { "READ_ONLY" } else { PHYSICAL }.into()))],
                )]);
            }
        }
        let (mut source, _) = stream_source(
            StreamScript {
                replies: rows,
                batches: vec![],
                pause_batches: false,
                unconfirmed_shutdown: false,
                generation: Some(1),
                change_generation_at: (change == "socket").then_some(9),
            },
            &request(),
        );
        source.describe().await.unwrap();
        drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
        assert!(!matches!(source.finish().await, Ok(SourceCompletion::Verified)), "{change}");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn cancellation_fences_limits_and_missing_native_owner_never_dispatch_followup_history_work() {
    for stopped in [
        CollectionStop::Cancelled,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::TimedOut,
        CollectionStop::Pressure,
        CollectionStop::ByteLimit,
    ] {
        let mut rows = replies(3, vec![]);
        rows[5] = Err(ScriptError::Stopped(stopped));
        let shutdown = if stopped == CollectionStop::CancellationUnconfirmed {
            SourceShutdown::Unconfirmed
        } else {
            SourceShutdown::Quiescent
        };
        let (mut source, trace) = stream_source(
            StreamScript {
                replies: rows,
                batches: vec![],
                pause_batches: false,
                unconfirmed_shutdown: stopped == CollectionStop::CancellationUnconfirmed,
                generation: Some(1),
                change_generation_at: None,
            },
            &request(),
        );
        assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), stopped);
        assert_eq!(source.query_count(), 6);
        assert_eq!(trace.calls().len(), 6);
        assert_eq!(source.close().await, shutdown);
    }
    for generation in [None, Some(0)] {
        let (mut source, _) = source(replies(3, vec![]), &request(), generation);
        assert_eq!(
            CollectionStop::from_error(&source.describe().await.unwrap_err()),
            CollectionStop::SourceUnavailable
        );
        assert_eq!(source.query_count(), 1);
        let _ = source.close().await;
    }
    let (mut paused, trace) = source(replies(3, vec![]), &request(), Some(1));
    trace.pause_on_query(7);
    assert!(tokio::time::timeout(std::time::Duration::from_millis(10), paused.describe()).await.is_err());
    assert_eq!(paused.query_count(), 7);
    assert_eq!(paused.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    let mut limited = request();
    limited.budget.max_queries = 11;
    let (mut source, _) = source(replies(3, vec![]), &limited, Some(1));
    source.describe().await.unwrap();
    drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(CollectionStop::from_error(&source.finish().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), 10);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
