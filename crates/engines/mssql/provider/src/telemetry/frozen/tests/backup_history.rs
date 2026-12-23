//! Recorded backups on each kind of server, from its own schema.
use crate::instance::test_support::epoch;
use crate::read::FrozenReader;
use crate::read::{ReadError, ReadResult};
use crate::resources::test_support::refusal;
use crate::resources::test_support::replace;
use crate::value::{Rec, Val};
use culprit_model::{ErrorCode, SourceState};
use culprit_mssql_knowledge::backup_history::fixture::Trace;
use culprit_mssql_knowledge::query_store::reads::history::fixture::opening;
use culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row;
use culprit_mssql_knowledge::resources::reads::history::fixture::latest_row;
use culprit_mssql_knowledge::{
    backup_history::{
        MAX_ROWS,
        reads::{BackupHistoryRequest, Capture},
    },
    session::FrozenRequest,
};
use culprit_protocol::CollectionSubject;
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;
use std::sync::atomic::Ordering;

fn bounded_budget(budget: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bounded("mssql.backup-history", budget)
}

fn declaration(budget: CollectionBudget) -> Capture {
    BackupHistoryRequest.capture(opening(CollectionSubject::Database, budget)).unwrap()
}

fn admission(edition: i64) -> Rec {
    if edition != 5 {
        return replace(&instance_pressure_row(), &[("observed_at", Val::Text("2020-01-01T06:00:00Z".into()))]);
    }
    replace(
        &latest_row("2020-01-01T05:59:59Z"),
        &[
            ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
            ("avg_cpu_percent", Val::Float(0.0)),
            ("avg_instance_cpu_percent", Val::Float(0.0)),
            ("max_worker_percent", Val::Float(0.0)),
            ("avg_data_io_percent", Val::Float(0.0)),
            ("avg_log_write_percent", Val::Float(0.0)),
        ],
    )
}

pub(super) fn replies(edition: i64, records: Vec<Rec>) -> Vec<ReadResult<Vec<Rec>>> {
    let mut rows = culprit_mssql_knowledge::backup_history::fixture::authority_replies(edition, "2020-01-01T06:00:00Z");
    rows.extend([
        Ok(vec![culprit_mssql_knowledge::backup_history::fixture::metadata_row(edition, "2020-01-01T06:00:00Z")]),
        Ok(vec![admission(edition)]),
        Ok(records),
        Ok(vec![culprit_mssql_knowledge::backup_history::fixture::metadata_row(edition, "2020-01-01T06:00:01Z")]),
    ]);
    if edition == 5 {
        rows.extend(culprit_mssql_knowledge::backup_history::fixture::authority_replies(
            edition,
            "2020-01-01T06:00:02Z",
        ));
    } else {
        rows.extend([
            Ok(vec![culprit_mssql_knowledge::backup_history::fixture::platform(edition, "2020-01-01T06:00:02Z")]),
            Ok(vec![epoch(100)]),
            Ok(vec![culprit_mssql_knowledge::backup_history::fixture::local(edition, "2020-01-01T06:00:02Z")]),
        ]);
    }
    rows.push(Ok(vec![culprit_mssql_knowledge::backup_history::fixture::metadata_row(
        edition,
        "2020-01-01T06:00:02Z",
    )]));
    rows
}

fn reader(
    rows: Vec<ReadResult<Vec<Rec>>>,
    budget: &CollectionBudget,
) -> (FrozenReader<culprit_mssql_knowledge::backup_history::fixture::Reader, Capture>, Arc<Trace>) {
    let bounded = bounded_budget(budget);
    let mut io = culprit_mssql_knowledge::backup_history::fixture::reader(rows);
    io.inner = io.inner.with_query_limit(bounded.max_queries);
    let trace = io.trace.clone();
    (FrozenReader::bind(io, declaration(bounded)), trace)
}

#[tokio::test]
async fn azure_boxed_and_mi_readers_use_the_original_authority_exact_paid_profiles_and_single_close() {
    let budget = CollectionBudget { page_rows: 1, ..Default::default() };
    for edition in [3, 5, 8] {
        let (mut reader, trace) = reader(
            replies(
                edition,
                vec![if edition == 5 {
                    culprit_mssql_knowledge::backup_history::fixture::azure_row()
                } else {
                    culprit_mssql_knowledge::backup_history::fixture::msdb_row()
                }],
            ),
            &budget,
        );
        let frame = reader.observe().await.unwrap();
        assert_eq!(
            frame.context.target.database().unwrap().incarnation.as_deref(),
            if edition == 5 { Some(culprit_mssql_knowledge::backup_history::fixture::DATABASE) } else { None }
        );
        assert_eq!(frame.context.has_qualified_local_owner(), edition != 5);
        assert_eq!(frame.coverage.state, SourceState::Partial);
        assert_eq!(frame.records.len(), 1);
        assert!(reader.verify().await.unwrap());
        assert_eq!(reader.query_count(), if edition == 5 { 9 } else { 12 });
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.closed.load(Ordering::SeqCst), 1);
        let sql = trace.sql.lock().unwrap();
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
    let budget = CollectionBudget::default();
    for denied in [false, true] {
        let mut rows = replies(3, vec![]);
        if denied {
            rows[6] = Err(refusal(ErrorCode::PermissionDenied, 300));
        }
        let (mut reader, trace) = reader(rows, &budget);
        let frame = reader.observe().await.unwrap();
        assert_eq!(frame.records.len(), 0);
        assert!(!frame.coverage.complete_scope);
        assert_eq!(frame.coverage.state, if denied { SourceState::Unavailable } else { SourceState::Partial });
        assert_eq!(frame.coverage.error_code, denied.then_some(ErrorCode::PermissionDenied));
        assert!(reader.verify().await.unwrap());
        assert_eq!(reader.query_count(), 12);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.closed.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn hyperscale_and_unknown_deployment_never_query_a_false_empty_population() {
    let budget = CollectionBudget::default();
    for tier in [Some("Hyperscale"), Some("future-tier"), None] {
        let mut rows = replies(5, vec![]);
        rows.remove(4).expect("the omitted boxed authority reply must be valid");
        rows.remove(3).expect("the omitted boxed authority reply must be valid");
        for index in [2, 3, 6] {
            let row = culprit_mssql_knowledge::backup_history::fixture::metadata_row(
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
        let (mut reader, trace) = reader(rows, &budget);
        let frame = reader.observe().await.unwrap();
        assert_eq!(frame.scope.hyperscale, if tier == Some("Hyperscale") { Some(true) } else { None });
        assert_eq!(frame.coverage.state, SourceState::Unavailable);
        assert!(frame.records.is_empty());
        assert!(reader.verify().await.unwrap());
        assert_eq!(reader.query_count(), 7);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert!(trace.sql.lock().unwrap().iter().all(|sql| !sql.contains("FROM sys.dm_database_backups b")));
    }
}

#[tokio::test]
async fn caller_row_limit_keeps_one_bounded_prefix_after_validating_the_native_lookahead() {
    let second = replace(
        &culprit_mssql_knowledge::backup_history::fixture::msdb_row(),
        &[
            ("backup_set_id", Val::Int(2)),
            ("backup_set_uuid", Val::Text("60000000-0000-0000-0000-000000000006".into())),
        ],
    );
    let limited = CollectionBudget { max_snapshot_rows: 1, ..Default::default() };
    let (mut reader, _) = reader(
        replies(3, vec![culprit_mssql_knowledge::backup_history::fixture::msdb_row(), second.clone()]),
        &limited,
    );
    let frame = reader.observe().await.unwrap();
    assert_eq!(frame.coverage.records, 1);
    assert_eq!(frame.coverage.stopped, Some(CollectionStop::RowLimit));
    assert_eq!(frame.records.len(), 1);
    assert!(reader.verify().await.unwrap());
    let _ = reader.close().await;
    let foreign = replace(
        &second,
        &[("database_guid", Val::Text(culprit_mssql_knowledge::backup_history::fixture::PHYSICAL.into()))],
    );
    let (mut reader, _) =
        self::reader(replies(3, vec![culprit_mssql_knowledge::backup_history::fixture::msdb_row(), foreign]), &limited);
    assert!(reader.observe().await.is_err());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn frame_role_or_database_drift_cannot_be_repaired_by_the_same_final_authority() {
    let budget = CollectionBudget::default();
    for (field, value) in [
        ("selected_database_id", Val::Int(8)),
        ("selected_database_guid", Val::Text(culprit_mssql_knowledge::backup_history::fixture::PHYSICAL.into())),
        ("selected_recovery_fork_guid", Val::Text(culprit_mssql_knowledge::backup_history::fixture::PHYSICAL.into())),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("updateability", Val::Null),
    ] {
        let mut rows = replies(3, vec![]);
        rows[6] = Ok(vec![replace(&culprit_mssql_knowledge::backup_history::fixture::msdb_row(), &[(field, value)])]);
        let (mut reader, trace) = reader(rows, &budget);
        assert!(reader.observe().await.is_err(), "{field}");
        assert_eq!(reader.query_count(), 7);
        assert_eq!(trace.sql.lock().unwrap().len(), 7);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn final_recreation_process_role_socket_or_metadata_changes_withhold_verified_completion() {
    for change in ["guid", "fork", "file", "role", "process", "metadata", "clock", "socket"] {
        let mut rows = replies(3, vec![culprit_mssql_knowledge::backup_history::fixture::msdb_row()]);
        match change {
            "process" => rows[9] = Ok(vec![epoch(101)]),
            "metadata" => {
                rows[11] = Ok(vec![replace(
                    &culprit_mssql_knowledge::backup_history::fixture::metadata_row(3, "2020-01-01T06:00:02Z"),
                    &[("layout_available", Val::Int(0))],
                )])
            }
            "clock" => {
                rows[10] = Ok(vec![culprit_mssql_knowledge::backup_history::fixture::local(3, "2019-01-01T06:00:02Z")])
            }
            "socket" => {}
            _ => {
                let field = match change {
                    "guid" => "database_guid",
                    "fork" => "recovery_fork_guid",
                    "file" => "database_file_guid",
                    _ => "updateability",
                };
                rows[10] = Ok(vec![replace(
                    &culprit_mssql_knowledge::backup_history::fixture::local(3, "2020-01-01T06:00:02Z"),
                    &[(
                        field,
                        Val::Text(
                            if change == "role" {
                                "READ_ONLY"
                            } else {
                                culprit_mssql_knowledge::backup_history::fixture::PHYSICAL
                            }
                            .into(),
                        ),
                    )],
                )]);
            }
        }
        let mut io = culprit_mssql_knowledge::backup_history::fixture::reader(rows);
        if change == "socket" {
            io.change_at = Some(9);
        }
        let mut reader =
            FrozenReader::bind(io, declaration(CollectionBudget { max_snapshot_rows: MAX_ROWS, ..Default::default() }));
        reader.observe().await.unwrap();
        assert!(!matches!(reader.verify().await, Ok(true)), "{change}");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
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
        rows[5] = Err(ReadError::Stopped(stopped));
        let mut io = culprit_mssql_knowledge::backup_history::fixture::reader(rows);
        io.inner.shutdown = if stopped == CollectionStop::CancellationUnconfirmed {
            SourceShutdown::Unconfirmed
        } else {
            SourceShutdown::Quiescent
        };
        let shutdown = io.inner.shutdown;
        let trace = io.trace.clone();
        let mut reader =
            FrozenReader::bind(io, declaration(CollectionBudget { max_snapshot_rows: MAX_ROWS, ..Default::default() }));
        assert_eq!(CollectionStop::from_error(&reader.observe().await.err().unwrap()), stopped);
        assert_eq!(reader.query_count(), 6);
        assert_eq!(trace.sql.lock().unwrap().len(), 6);
        assert_eq!(reader.close().await, shutdown);
    }
    for generation in [None, Some(0)] {
        let mut io = culprit_mssql_knowledge::backup_history::fixture::reader(replies(3, vec![]));
        io.generation = generation;
        let mut reader =
            FrozenReader::bind(io, declaration(CollectionBudget { max_snapshot_rows: MAX_ROWS, ..Default::default() }));
        assert_eq!(
            CollectionStop::from_error(&reader.observe().await.err().unwrap()),
            CollectionStop::SourceUnavailable
        );
        assert_eq!(reader.query_count(), 1);
        let _ = reader.close().await;
    }
    let mut io = culprit_mssql_knowledge::backup_history::fixture::reader(replies(3, vec![]));
    io.inner = io.inner.pause_on_query(7);
    let trace = io.trace.clone();
    let mut reader =
        FrozenReader::bind(io, declaration(CollectionBudget { max_snapshot_rows: MAX_ROWS, ..Default::default() }));
    assert!(tokio::time::timeout(std::time::Duration::from_millis(10), reader.observe()).await.is_err());
    assert_eq!(reader.query_count(), 7);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.closed.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn caller_intersection_and_query_ceiling_never_expand_the_manual_unqualified_profile() {
    let requested = CollectionBudget {
        page_rows: 1,
        page_bytes: 4096,
        total_bytes: 8192,
        max_pages: 2,
        max_queries: 10,
        max_snapshot_rows: 2,
        statement_timeout_ms: 500,
        total_timeout_ms: 2000,
        ..Default::default()
    };
    assert_eq!(bounded_budget(&requested), requested);
    let upper = bounded_budget(&CollectionBudget::upper_limits());
    assert_eq!(upper.max_queries, 12 + crate::read::ReadSession::SESSION_SETUP_QUERIES);
    assert_eq!(upper.max_snapshot_rows, 64);
    assert_eq!(upper.statement_timeout_ms, 1000);
    assert_eq!(upper.total_timeout_ms, 5000);
    let limited = CollectionBudget { max_queries: 10, ..Default::default() };
    let (mut reader, _) = reader(replies(3, vec![]), &limited);
    reader.observe().await.unwrap();
    assert_eq!(CollectionStop::from_error(&reader.verify().await.err().unwrap()), CollectionStop::QueryLimit);
    assert_eq!(reader.query_count(), 10);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
