//! Composed SQL Server Cleanup snapshot tests driven through the installed SQL Server binding.

use super::*;
use culprit_core::{
    facts::{EngineFact, MssqlFact},
    source_id,
};
use culprit_model::{
    coverage::{SourceState, StateSourceCoverage},
    error::{Error, ErrorCode},
    error_detail::CollectionStop,
    time::SourceContinuity,
};
use culprit_mssql::cleanup::capture::CLEANUP_HORIZON_OBSERVATION_KEY;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourcePartition, SourceShutdown, TelemetryStream};

fn cleanup_request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Cleanup),
        budget: CollectionBudget { page_rows: 1, ..Default::default() },
    }
}

fn open_transaction_row() -> NativeRow {
    NativeRow::of(&[
        ("confirmed", Val::Int(1)),
        ("session_id", Val::Text("42".into())),
        ("session_generation", Val::Text("2020-01-01T07:00:00.1533333".into())),
        ("transaction_id", Val::Text("9007199254740993".into())),
        ("transaction_generation", Val::Text("2020-01-01T07:58:30.1533333".into())),
        ("native_observed_at", Val::Text("2020-01-01T08:00:00.1533333".into())),
        ("program_name", Val::Null),
        ("status", Val::Text("running".into())),
        ("log_record_count", Val::Int(0)),
        ("log_bytes_used", Val::Int(0)),
        ("begin_lsn", Val::Null),
        ("row_version_participant", Val::Int(1)),
        ("snapshot_isolation", Val::Int(1)),
        ("transaction_sequence_number", Val::Int(9_007_199_254_740_993)),
        ("versioning_age_seconds", Val::Int(30)),
    ])
}

fn version_store_row() -> NativeRow {
    NativeRow::of(&[("native_rows", Val::Int(1)), ("known_rows", Val::Int(1)), ("reserved_space_kb", Val::Int(0))])
}

fn pvs_layout_row(edition: i64, major: i64, view: i64, column: i64) -> NativeRow {
    NativeRow::of(&[
        ("edition", Val::Int(edition)),
        ("major", Val::Int(major)),
        ("native_view", Val::Int(view)),
        ("adr_column", Val::Int(column)),
    ])
}

fn cleanup_clock(at: &str) -> NativeRow {
    NativeRow::of(&[("observed_at", Val::Text(at.into())), ("metadata_visibility", Val::Int(1))])
}

fn cleanup_replies(horizon: std::result::Result<Vec<NativeRow>, ScriptError>) -> Replies {
    vec![
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![database_context(3)]),
        horizon,
        Ok(vec![version_store_row()]),
        Ok(vec![pvs_layout_row(3, 16, 1, 1)]),
        Ok(vec![NativeRow::of(&[("adr", Val::Int(0))])]),
        Ok(vec![cleanup_clock("2020-01-01T06:00:01Z")]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![replace(&database_context(3), &[("observed_at", Val::Text("2020-01-01T06:00:02Z".into()))])]),
    ]
}

fn horizon_coverage(description: &CollectionDescription) -> &StateSourceCoverage {
    description
        .observation
        .snapshot()
        .unwrap()
        .sources
        .iter()
        .find(|coverage| coverage.source == source_id::OPEN_TRANSACTIONS)
        .unwrap()
}

fn find_horizon_record(
    records: &[TelemetryRecord],
) -> Option<(&TelemetryRecord, &Observation, &culprit_mssql::operations::transactions::MssqlCleanupHorizon)> {
    records.iter().find_map(|record| match record {
        TelemetryRecord::Operational(observation) => match &observation.body {
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlCleanupHorizon(horizon))) => {
                Some((record, observation, horizon))
            }
            _ => None,
        },
        _ => None,
    })
}

#[tokio::test]
async fn cleanup_horizon_positive_and_unattributed_compose_valid_observations_through_binding() {
    let request = cleanup_request();

    // 1. Single confirmed holder binds a complete, valid MssqlCleanupHorizon observation.
    let (mut src, trace) = source(cleanup_replies(Ok(vec![open_transaction_row()])), &request, Some(1));
    let description = src.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    assert!(description.snapshot_read_context().unwrap().has_qualified_local_owner());
    let coverage = horizon_coverage(&description);
    assert_eq!(coverage.state, SourceState::Collected);
    assert_eq!(coverage.records, 1);
    assert!(coverage.complete_scope);
    let records = drain_stream(src.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(records.len(), 2);
    let (record, observation, horizon) = find_horizon_record(&records).unwrap();
    assert!(observation.is_valid());
    assert_eq!(observation.source, source_id::OPEN_TRANSACTIONS);
    assert_eq!(observation.key, CLEANUP_HORIZON_OBSERVATION_KEY);
    let confirmed = horizon.oldest_confirmed.as_ref().unwrap();
    assert_eq!(confirmed.session.id, "42");
    assert_eq!(confirmed.transaction.id, "9007199254740993");
    assert_eq!(confirmed.session.generation, "2020-01-01T07:00:00.1533333");
    assert_eq!(confirmed.transaction.generation, "2020-01-01T07:58:30.1533333");
    assert_eq!(confirmed.age_seconds.as_deref(), Some("90"));
    assert_eq!(confirmed.versioning_age_seconds.as_deref(), Some("30"));
    assert_eq!(confirmed.transaction_sequence_number.as_deref(), Some("9007199254740993"));
    assert!(horizon.oldest_unattributed_versioning.is_none());
    export_roundtrip(&description, "cleanup-horizon-positive", record.clone());
    assert_eq!(src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(src.query_count(), 11);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);

    // 2. Confirmed + unattributed global versioning holder keeps both separate with partial scope.
    let unattributed = replace(
        &open_transaction_row(),
        &[
            ("confirmed", Val::Int(0)),
            ("session_id", Val::Text("43".into())),
            ("transaction_id", Val::Text("9007199254740994".into())),
            ("snapshot_isolation", Val::Int(0)),
        ],
    );
    let (mut src, _) = source(cleanup_replies(Ok(vec![open_transaction_row(), unattributed])), &request, Some(1));
    let description = src.describe().await.unwrap();
    let coverage = horizon_coverage(&description);
    assert_eq!(coverage.state, SourceState::Partial);
    assert!(!coverage.complete_scope);
    let records = drain_stream(src.as_mut(), TelemetryStream::OperationalSamples).await;
    let (record, observation, horizon) = find_horizon_record(&records).unwrap();
    assert!(observation.is_valid());
    assert_eq!(horizon.oldest_confirmed.as_ref().unwrap().transaction.id, "9007199254740993");
    let unowned = horizon.oldest_unattributed_versioning.as_ref().unwrap();
    assert_eq!(unowned.session.id, "43");
    assert_eq!(unowned.transaction.id, "9007199254740994");
    assert_eq!(unowned.transaction_sequence_number.as_deref(), Some("9007199254740993"));
    assert_eq!(unowned.observed_time_without_offset, "2020-01-01T08:00:00.1533333");
    export_roundtrip(&description, "cleanup-horizon-unattributed", record.clone());
    assert_eq!(src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn cleanup_horizon_empty_and_future_clock_preserve_valid_bound_measurements() {
    let request = cleanup_request();

    // 1. Successful empty horizon binds a valid empty MssqlCleanupHorizon measurement.
    let (mut src, _) = source(cleanup_replies(Ok(vec![])), &request, Some(1));
    let description = src.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    let coverage = horizon_coverage(&description);
    assert_eq!(coverage.state, SourceState::Collected);
    assert_eq!(coverage.records, 1);
    assert!(coverage.complete_scope);
    let records = drain_stream(src.as_mut(), TelemetryStream::OperationalSamples).await;
    let (record, observation, horizon) = find_horizon_record(&records).unwrap();
    assert!(observation.is_valid());
    assert!(horizon.oldest_confirmed.is_none());
    assert!(horizon.oldest_unattributed_versioning.is_none());
    export_roundtrip(&description, "cleanup-horizon-empty", record.clone());
    assert_eq!(src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);

    // 2. Future native begin time retains the holder with age_seconds = None rather than fabricating zero.
    let future = replace(
        &open_transaction_row(),
        &[("transaction_generation", Val::Text("2020-01-01T08:00:00.1533334".into()))],
    );
    let (mut src, _) = source(cleanup_replies(Ok(vec![future])), &request, Some(1));
    let description = src.describe().await.unwrap();
    let records = drain_stream(src.as_mut(), TelemetryStream::OperationalSamples).await;
    let (record, observation, horizon) = find_horizon_record(&records).unwrap();
    assert!(observation.is_valid());
    assert_eq!(horizon.oldest_confirmed.as_ref().unwrap().age_seconds, None);
    export_roundtrip(&description, "cleanup-horizon-future", record.clone());
    assert_eq!(src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn cleanup_horizon_permission_denial_and_stops_never_fabricate_empty_or_run_followup_sql() {
    let request = cleanup_request();

    // 1. Permission denial marks OPEN_TRANSACTIONS unavailable while keeping independent version-store facts.
    let denied = Err(ScriptError::Source(Error::new(ErrorCode::PermissionDenied, "denied open transactions")));
    let (mut src, _) = source(cleanup_replies(denied), &request, Some(1));
    let description = src.describe().await.unwrap();
    let coverage = horizon_coverage(&description);
    assert_eq!(coverage.state, SourceState::Unavailable);
    assert_eq!(coverage.error_code, Some(ErrorCode::PermissionDenied));
    assert_eq!(coverage.records, 0);
    assert!(!coverage.complete_scope);
    let records = drain_stream(src.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(records.len(), 1);
    assert!(find_horizon_record(&records).is_none());
    assert_eq!(src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);

    // 2. Hard stops (TimedOut, Cancelled, CancellationUnconfirmed) halt before sibling cleanup reads.
    for stop in [CollectionStop::TimedOut, CollectionStop::Cancelled, CollectionStop::CancellationUnconfirmed] {
        let (mut src, trace) = source(cleanup_replies(Err(ScriptError::Stopped(stop))), &request, Some(1));
        if stop == CollectionStop::CancellationUnconfirmed {
            trace.unconfirmed_shutdown();
        }
        let error = src.describe().await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert_eq!(src.query_count(), 4);
        assert_eq!(trace.calls().len(), 4);
        assert!(src.finish().await.is_err());
        assert_eq!(
            src.close().await,
            if stop == CollectionStop::CancellationUnconfirmed {
                SourceShutdown::Unconfirmed
            } else {
                SourceShutdown::Quiescent
            }
        );
    }
}

fn pvs_row() -> NativeRow {
    NativeRow::of(&[
        ("pvs_filegroup_id", Val::Int(1)),
        ("persistent_version_store_size_kb", Val::Int(9_007_199_254_740_993)),
        ("online_index_version_store_size_kb", Val::Null),
        ("current_aborted_transaction_count", Val::Int(0)),
        ("oldest_active_transaction_id", Val::Int(9_007_199_254_740_993)),
        ("min_transaction_timestamp", Val::Int(-1)),
        ("offrow_version_cleaner_start_time", Val::Text("2020-01-01T07:58:30.1533333".into())),
        ("offrow_version_cleaner_end_time", Val::Null),
    ])
}

fn cleanup_adr_replies(adr: bool) -> Replies {
    let mut replies = vec![
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![database_context(3)]),
        Ok(vec![open_transaction_row()]),
        Ok(vec![version_store_row()]),
        Ok(vec![pvs_layout_row(3, 16, 1, 1)]),
        Ok(vec![NativeRow::of(&[("adr", Val::Int(i64::from(adr)))])]),
    ];
    if adr {
        replies.push(Ok(vec![pvs_row()]));
    }
    replies.extend([
        Ok(vec![cleanup_clock("2020-01-01T06:00:01Z")]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![replace(&database_context(3), &[("observed_at", Val::Text("2020-01-01T06:00:02Z".into()))])]),
    ]);
    replies
}

#[tokio::test]
async fn cleanup_adr_off_on_and_missing_authority_and_final_drift_preserve_exact_semantics() {
    for adr in [false, true] {
        let (mut src, trace) = source(cleanup_adr_replies(adr), &cleanup_request(), Some(1));
        let description = src.describe().await.unwrap();
        assert!(description.snapshot_read_context().unwrap().has_qualified_local_owner());
        assert_eq!(description.target.database().unwrap().incarnation, None);
        assert_eq!(description.continuity, SourceContinuity::Unverified);
        let snapshot = description.observation.snapshot().unwrap();
        assert_eq!(snapshot.sources.len(), 3);
        assert_eq!(snapshot.sources[2].state, if adr { SourceState::Collected } else { SourceState::NotApplicable });
        let records = drain_stream(src.as_mut(), TelemetryStream::OperationalSamples).await;
        assert_eq!(records.len(), if adr { 3 } else { 2 });
        assert_eq!(src.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(src.query_count(), if adr { 12 } else { 11 });
        assert_eq!(src.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
        let sql = trace_sql(&trace);
        assert_eq!(sql.iter().filter(|sql| sql.contains("sys.dm_tran_version_store_space_usage")).count(), 1);
        assert_eq!(sql.iter().filter(|sql| sql.contains("sys.dm_tran_database_transactions")).count(), 1);
        assert!(sql.iter().all(|sql| !sql.contains("sys.dm_user_db_resource_governance")));
    }

    for (field, value) in
        [("database_guid", Val::Null), ("recovery_fork_guid", Val::Null), ("updateability", Val::Null)]
    {
        let mut rows = cleanup_adr_replies(false);
        rows[2] = Ok(vec![replace(&database_context(3), &[(field, value)])]);
        let (mut src, trace) = source(rows, &cleanup_request(), Some(1));
        assert!(src.describe().await.is_err(), "{field}");
        assert_eq!(src.query_count(), 3);
        assert_eq!(src.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.calls().len(), 3);
    }
    for generation in [None, Some(0)] {
        let (mut src, _) = source(cleanup_adr_replies(false), &cleanup_request(), generation);
        assert_eq!(CollectionStop::from_error(&src.describe().await.unwrap_err()), CollectionStop::SourceUnavailable);
        assert_eq!(src.query_count(), 3);
        assert_eq!(src.close().await, SourceShutdown::Quiescent);
    }

    for (field, value) in [
        ("database_guid", Val::Text("replacement".into())),
        ("database_file_guid", Val::Text("replacement".into())),
        ("recovery_fork_guid", Val::Text("replacement".into())),
        ("updateability", Val::Text("READ_ONLY".into())),
    ] {
        let mut rows = cleanup_adr_replies(false);
        rows[10] = Ok(vec![replace(
            &database_context(3),
            &[(field, value), ("observed_at", Val::Text("2020-01-01T06:00:02Z".into()))],
        )]);
        let (mut src, _) = source(rows, &cleanup_request(), Some(1));
        src.describe().await.unwrap();
        drain_stream(src.as_mut(), TelemetryStream::OperationalSamples).await;
        assert_eq!(src.finish().await.unwrap(), SourceCompletion::Changed, "{field}");
        assert_eq!(src.close().await, SourceShutdown::Quiescent);
    }

    let (mut changed, trace) = source(cleanup_adr_replies(false), &cleanup_request(), Some(1));
    trace.change_generation_at(9);
    changed.describe().await.unwrap();
    drain_stream(changed.as_mut(), TelemetryStream::OperationalSamples).await;
    assert!(!matches!(changed.finish().await, Ok(SourceCompletion::Verified)));
    assert_eq!(changed.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn cleanup_backwards_clock_visibility_limits_and_azure_builtin_safety_hold() {
    let mut rows = cleanup_adr_replies(false);
    rows[7] = Ok(vec![cleanup_clock("2019-01-01T06:00:00Z")]);
    let (mut src, _) = source(rows, &cleanup_request(), Some(1));
    assert_eq!(CollectionStop::from_error(&src.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);

    let mut limited = cleanup_request();
    limited.budget.max_queries = 11;
    let (mut src, _) = source(cleanup_adr_replies(false), &limited, Some(1));
    src.describe().await.unwrap();
    drain_stream(src.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(CollectionStop::from_error(&src.finish().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(src.query_count(), 10);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);

    let mut limited = cleanup_request();
    limited.budget.max_snapshot_rows = 1;
    let (mut src, _) = source(cleanup_adr_replies(false), &limited, Some(1));
    assert_eq!(CollectionStop::from_error(&src.describe().await.unwrap_err()), CollectionStop::RowLimit);
    assert_eq!(src.query_count(), 4);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);

    let mut rows = cleanup_adr_replies(false);
    for index in [2, 10] {
        let at = if index == 2 { "2020-01-01T06:00:00Z" } else { "2020-01-01T06:00:02Z" };
        rows[index] = Ok(vec![replace(
            &database_context(3),
            &[("database_wide", Val::Int(0)), ("observed_at", Val::Text(at.into()))],
        )]);
    }
    let (mut src, _) = source(rows, &cleanup_request(), Some(1));
    let description = src.describe().await.unwrap();
    let coverage = &description.observation.snapshot().unwrap().sources[0];
    assert_eq!(coverage.state, SourceState::Partial);
    assert!(!coverage.complete_scope);
    assert_eq!(drain_stream(src.as_mut(), TelemetryStream::OperationalSamples).await.len(), 2);
    assert_eq!(src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);

    let mut rows = cleanup_adr_replies(false);
    rows[10] = Ok(vec![replace(
        &database_context(3),
        &[("database_wide", Val::Int(0)), ("observed_at", Val::Text("2020-01-01T06:00:02Z".into()))],
    )]);
    let (mut src, _) = source(rows, &cleanup_request(), Some(1));
    src.describe().await.unwrap();
    drain_stream(src.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(src.finish().await.unwrap(), SourceCompletion::Changed);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);

    let platform = replace(
        &instance_metadata(),
        &[("edition", Val::Int(5)), ("machine_name", Val::Null), ("process_id", Val::Null)],
    );
    let mut bounded = cleanup_request();
    bounded.budget = culprit_mssql_provider::capture_budgets::cleanup(&bounded.budget);
    for hyperscale in [true, false] {
        let azure_primary =
            if hyperscale { database_context(5) } else { replace(&database_context(5), &[("replica_id", Val::Null)]) };
        let azure_final = replace(&azure_primary, &[("observed_at", Val::Text("2020-01-01T06:00:02Z".into()))]);
        let rows = vec![
            Ok(vec![platform.clone()]),
            Ok(vec![azure_primary]),
            Ok(vec![open_transaction_row()]),
            Err(ScriptError::Source(Error::new(ErrorCode::PermissionDenied, "tempdb version store unavailable"))),
            Ok(vec![pvs_layout_row(5, 12, 1, 1)]),
            Ok(vec![NativeRow::of(&[("adr", Val::Int(1))])]),
            Ok(vec![pvs_row()]),
            Ok(vec![cleanup_clock("2020-01-01T06:00:01Z")]),
            Ok(vec![azure_final]),
        ];
        let admission = builtin_baseline_admission(&bounded, || true);
        let (mut src, _) = safety_source(rows, &bounded, &admission, Some(1));
        let description = src.describe().await.unwrap();
        assert_eq!(description.partition == SourcePartition::Target, !hyperscale);
        assert!(description.partition_is_consistent());
        let snapshot = description.observation.snapshot().unwrap();
        assert_eq!(snapshot.sources[0].state, SourceState::Collected);
        assert_eq!(snapshot.sources[1].state, SourceState::Unavailable);
        assert_eq!(snapshot.sources[2].state, SourceState::Collected);
        assert_eq!(drain_stream(src.as_mut(), TelemetryStream::OperationalSamples).await.len(), 2);
        assert_eq!(src.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(src.close().await, SourceShutdown::Quiescent);
    }

    let readonly =
        replace(&database_context(5), &[("replica_id", Val::Null), ("updateability", Val::Text("READ_ONLY".into()))]);
    let (mut refused, trace) = source(vec![Ok(vec![platform]), Ok(vec![readonly])], &cleanup_request(), Some(1));
    assert_eq!(refused.describe().await.unwrap_err().code, ErrorCode::Unsupported);
    assert_eq!(refused.query_count(), 2);
    assert_eq!(refused.close().await, SourceShutdown::Quiescent);
    assert!(trace_sql(&trace).iter().all(|sql| !sql.contains("sys.dm_tran_database_transactions")));
}
