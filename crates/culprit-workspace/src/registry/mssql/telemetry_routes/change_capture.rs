//! Composed SQL Server CDC and Change Feed tests driven through the installed SQL Server binding.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql::operations::change_capture::ChangeCapturePoint;
use culprit_mssql_portable::capture::MssqlDataset;

use super::*;
use culprit_core::facts::{EngineFact, MssqlFact};
use culprit_model::{
    coverage::SourceState,
    error::{Error, ErrorCode},
    error_detail::CollectionStop,
    time::{ResetMarker, SourceContinuity},
};
use culprit_mssql::operations::{
    cdc::{MAX_MSSQL_CDC_ERROR_ROWS, MssqlCdcData, MssqlCdcPermission},
    change_feed::MAX_MSSQL_CHANGE_FEED_ERROR_ROWS,
};
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};

fn request(dataset: MssqlDataset) -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(dataset))),
        budget: CollectionBudget::default(),
    }
}

fn authority(at: &str) -> NativeRow {
    replace(
        &database_context(3),
        &[
            ("selected_database_id", Val::Int(5)),
            ("catalog_database_id", Val::Int(5)),
            ("observed_at", Val::Text(at.into())),
        ],
    )
}

fn cdc_status_row() -> NativeRow {
    NativeRow::of(&[
        ("database_id", Val::Int(5)),
        ("observed_at", Val::Text("2020-01-01T06:00:00.200Z".into())),
        ("enabled", Val::Int(1)),
        ("has_permission", Val::Int(1)),
        ("scan_layout", Val::Int(1)),
        ("error_layout", Val::Int(1)),
    ])
}

fn cdc_scan_row() -> NativeRow {
    NativeRow::of(&[
        ("database_id", Val::Int(5)),
        ("observed_at", Val::Text("2020-01-01T06:00:00.400Z".into())),
        ("session_id", Val::Int(0)),
        ("started", Val::Text("2019-12-31T23:00:00".into())),
        ("ended", Val::Null),
        ("scan_phase", Val::Text("Aggregate".into())),
        ("duration", Val::Int(0)),
        ("error_count", Val::Int(1)),
        ("tran_count", Val::Int(2)),
        ("log_record_count", Val::Int(8)),
        ("command_count", Val::Null),
        ("failed_sessions_count", Val::Int(1)),
        ("latency", Val::Int(0)),
        ("last_commit", Val::Null),
        ("last_cdc_commit", Val::Null),
        ("start_lsn", Val::Text("0".into())),
        ("current_lsn", Val::Text("0".into())),
        ("end_lsn", Val::Null),
    ])
}

fn cdc_error_row() -> NativeRow {
    NativeRow::of(&[
        ("database_id", Val::Int(5)),
        ("observed_at", Val::Text("2020-01-01T06:00:00.600Z".into())),
        ("session_id", Val::Int(7)),
        ("phase_number", Val::Int(2)),
        ("entered", Val::Text("2019-12-31T23:00:00.999".into())),
        ("error_number", Val::Int(2628)),
        ("error_severity", Val::Int(16)),
        ("error_state", Val::Int(1)),
        ("start_lsn", Val::Text("00000016:00000058:0001".into())),
        ("begin_lsn", Val::Null),
        ("sequence_value", Val::Text("0".into())),
    ])
}

fn cf_availability_row() -> NativeRow {
    NativeRow::of(&[
        ("database_id", Val::Int(5)),
        ("observed_at", Val::Text("2020-01-01T06:00:00.200Z".into())),
        ("has_database_state", Val::Int(1)),
        ("has_database_performance_state", Val::Int(0)),
        ("scan_layout", Val::Int(1)),
        ("error_layout", Val::Int(1)),
    ])
}

fn cf_scan_row() -> NativeRow {
    NativeRow::of(&[
        ("database_id", Val::Int(5)),
        ("observed_at", Val::Text("2020-01-01T06:00:00.400Z".into())),
        ("session_id", Val::Int(0)),
        ("started", Val::Text("2019-12-31T23:00:00".into())),
        ("ended", Val::Null),
        ("batch_processing_phase", Val::Text("Aggregate".into())),
        ("duration", Val::Int(0)),
        ("error_count", Val::Int(1)),
        ("batch_start_lsn", Val::Text("0".into())),
        ("currently_processed_lsn", Val::Text("0".into())),
        ("batch_end_lsn", Val::Null),
        ("tran_count", Val::Int(9_007_199_254_740_993)),
        ("currently_processed_commit_lsn", Val::Null),
        ("processed_commit", Val::Null),
        ("log_record_count", Val::Int(8)),
        ("schema_change_count", Val::Int(0)),
        ("command_count", Val::Null),
        ("latency", Val::Int(3)),
        ("empty_scan_count", Val::Int(2)),
        ("failed_sessions_count", Val::Int(1)),
    ])
}

fn cf_error_row() -> NativeRow {
    NativeRow::of(&[
        ("database_id", Val::Int(5)),
        ("observed_at", Val::Text("2020-01-01T06:00:00.600Z".into())),
        ("session_id", Val::Int(0)),
        ("source_task", Val::Int(5)),
        ("table_id", Val::Null),
        ("table_group_id", Val::Null),
        ("capture_phase_number", Val::Null),
        ("entered", Val::Text("2019-12-31T23:00:00.999".into())),
        ("error_number", Val::Int(2628)),
        ("error_severity", Val::Int(16)),
        ("error_state", Val::Int(1)),
        ("batch_start_lsn", Val::Text("0".into())),
        ("batch_end_lsn", Val::Text("0".into())),
        ("tran_begin_lsn", Val::Null),
        ("tran_commit_lsn", Val::Null),
        ("sequence_value", Val::Text("0".into())),
        ("command_id", Val::Null),
    ])
}

fn cdc_replies() -> Replies {
    vec![
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:00Z")]),
        Ok(vec![cdc_status_row()]),
        Ok(vec![instance_pressure()]),
        Ok(vec![cdc_scan_row()]),
        Ok(vec![instance_pressure()]),
        Ok(vec![cdc_error_row()]),
        Ok(vec![NativeRow::of(&[
            ("observed_at", Val::Text("2020-01-01T06:00:01Z".into())),
            ("metadata_visibility", Val::Int(1)),
        ])]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:02Z")]),
    ]
}

fn cf_replies() -> Replies {
    let mut rows = cdc_replies();
    rows[3] = Ok(vec![cf_availability_row()]);
    rows[5] = Ok(vec![cf_scan_row()]);
    rows[7] = Ok(vec![cf_error_row()]);
    rows
}

#[tokio::test]
async fn original_cdc_owner_keeps_exact_twelve_dispatches_unknown_reset_and_three_independent_sources() {
    let (mut source, trace) = source(cdc_replies(), &request(MssqlDataset::Cdc), Some(1));
    let description = source.describe().await.unwrap();
    let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(rows.len(), 3);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 12);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    assert_eq!(description.continuity, SourceContinuity::Unverified);
    assert_eq!(description.target.database().unwrap().incarnation, None);
    for row in rows {
        let exported = export_roundtrip(&description, "cdc-original", row);
        let TelemetryRecord::Operational(row) = exported.record else { unreachable!() };
        let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlCdc(point))) = row.body else { unreachable!() };
        assert!(description.accepts_change_capture_point(ChangeCapturePoint::Cdc(&point)));
        assert_eq!(point.reset, ResetMarker::Unknown);
    }
    assert!(trace_sql(&trace).iter().all(|sql| !sql.contains("error_message")));
}

#[tokio::test]
async fn disabled_null_permission_and_readonly_cdc_do_not_query_or_invent_empty_native_populations() {
    for change in ["disabled", "null", "denied", "readonly"] {
        let mut rows = cdc_replies();
        let (key, value) = match change {
            "disabled" => ("enabled", Val::Int(0)),
            "null" => ("enabled", Val::Null),
            _ => ("has_permission", Val::Int(0)),
        };
        if change == "readonly" {
            for index in [2, 11] {
                let original = rows[index].as_ref().unwrap()[0].clone();
                rows[index] = Ok(vec![replace(&original, &[("updateability", Val::Text("READ_ONLY".into()))])]);
            }
        } else {
            rows[3] = Ok(vec![replace(&cdc_status_row(), &[(key, value)])]);
        }
        rows.drain(4..8);
        let (mut source, _) = source(rows, &request(MssqlDataset::Cdc), Some(1));
        let description = source.describe().await.unwrap();
        assert_eq!(drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await.len(), 1);
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), 8);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        let expected = if change == "disabled" { SourceState::NotApplicable } else { SourceState::Unavailable };
        assert!(
            description.observation.snapshot().unwrap().sources.iter().skip(1).all(|source| source.state == expected),
            "{change}"
        );
    }
}

#[tokio::test]
async fn one_denied_cdc_dmv_preserves_other_facts_and_fences_prevent_followup_sql() {
    let mut rows = cdc_replies();
    rows[5] = Err(ScriptError::Source(Error::new(ErrorCode::PermissionDenied, "native denial")));
    let (mut source, _) = source(rows, &request(MssqlDataset::Cdc), Some(1));
    let description = source.describe().await.unwrap();
    assert_eq!(drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await.len(), 2);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(description.observation.snapshot().unwrap().sources[1].error_code, Some(ErrorCode::PermissionDenied));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    for stop in [
        CollectionStop::TimedOut,
        CollectionStop::Cancelled,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::QueryLimit,
        CollectionStop::SourceChanged,
    ] {
        let mut rows = cdc_replies();
        rows[5] = Err(ScriptError::Stopped(stop));
        let (mut source, trace) = self::source(rows, &request(MssqlDataset::Cdc), Some(1));
        assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), stop);
        assert_eq!(source.query_count(), 6);
        let _ = source.close().await;
        assert_eq!(trace.calls().len(), 6);
        assert_eq!(trace.close_count(), 1);
    }
}

#[tokio::test]
async fn cdc_error_lookahead_keeps_duplicate_original_positions_and_explicit_partial_coverage() {
    let mut rows = cdc_replies();
    rows[7] = Ok(vec![cdc_error_row(); MAX_MSSQL_CDC_ERROR_ROWS + 1]);
    let (mut source, _) = source(rows, &request(MssqlDataset::Cdc), Some(1));
    let description = source.describe().await.unwrap();
    let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    let coverage = &description.observation.snapshot().unwrap().sources[2];
    assert_eq!(coverage.records, 64);
    assert_eq!(coverage.state, SourceState::Partial);
    assert!(!coverage.complete_scope);
    assert_eq!(coverage.stopped, Some(CollectionStop::RowLimit));
    let errors = rows
        .iter()
        .filter_map(|row| match row {
            TelemetryRecord::Operational(row) => match &row.body {
                ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlCdc(point)))
                    if matches!(point.data, MssqlCdcData::Error(_)) =>
                {
                    Some(point.position)
                }
                _ => None,
            },
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(errors, (1..=64).collect::<Vec<_>>());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn missing_cdc_layout_and_final_owner_changes_and_limits_preserve_exact_semantics() {
    let mut rows = cdc_replies();
    rows[3] = Ok(vec![replace(&cdc_status_row(), &[("scan_layout", Val::Int(0))])]);
    rows.drain(4..6);
    let (mut source, trace) = source(rows, &request(MssqlDataset::Cdc), Some(1));
    let description = source.describe().await.unwrap();
    assert_eq!(drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await.len(), 2);
    assert_eq!(description.observation.snapshot().unwrap().sources[1].state, SourceState::Unavailable);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 10);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(!trace_sql(&trace).iter().any(|sql| sql.contains("FROM sys.dm_cdc_log_scan_sessions")));

    for change in ["role", "member", "database", "clock"] {
        let mut rows = cdc_replies();
        let index = if change == "member" { 9 } else { 11 };
        let original = rows[index].as_ref().unwrap()[0].clone();
        let (key, value) = match change {
            "role" => ("updateability", Val::Text("READ_ONLY".into())),
            "member" => ("process_id", Val::Int(43)),
            "database" => ("database_guid", Val::Text("other".into())),
            _ => ("observed_at", Val::Text("2019-01-01T06:00:00Z".into())),
        };
        rows[index] = Ok(vec![replace(&original, &[(key, value)])]);
        let (mut source, _) = self::source(rows, &request(MssqlDataset::Cdc), Some(1));
        source.describe().await.unwrap();
        drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
        assert!(!matches!(source.finish().await, Ok(SourceCompletion::Verified)), "{change}");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    for generation in [None, Some(0)] {
        let (mut source, _) = self::source(cdc_replies(), &request(MssqlDataset::Cdc), generation);
        assert!(source.describe().await.is_err());
        assert_eq!(source.query_count(), 3);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    let mut foreign = cdc_replies();
    foreign[5] = Ok(vec![replace(&cdc_scan_row(), &[("database_id", Val::Int(1))])]);
    let (mut source, _) = self::source(foreign, &request(MssqlDataset::Cdc), Some(1));
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let mut limit = request(MssqlDataset::Cdc);
    limit.budget.max_queries = 6;
    let (mut source, _) = self::source(cdc_replies(), &limit, Some(1));
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), 5);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn cdc_2019_permission_and_one_row_budget_preserve_status_without_extra_dispatch() {
    let mut rows = cdc_replies();
    for index in [0, 9] {
        let original = rows[index].as_ref().unwrap()[0].clone();
        rows[index] = Ok(vec![replace(&original, &[("major", Val::Text("15".into()))])]);
    }
    for index in [2, 11] {
        let original = rows[index].as_ref().unwrap()[0].clone();
        rows[index] = Ok(vec![replace(&original, &[("major", Val::Int(15))])]);
    }
    let (mut source, _) = source(rows, &request(MssqlDataset::Cdc), Some(1));
    source.describe().await.unwrap();
    let records = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(records.iter().any(|row| matches!(
        row,
        TelemetryRecord::Operational(row) if matches!(
            &row.body,
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlCdc(point)))
                if matches!(&point.data, MssqlCdcData::Status(status) if status.native_major == 15 && status.permission == MssqlCdcPermission::ViewDatabaseState)
        )
    )));

    let mut rows = cdc_replies();
    rows.drain(4..8);
    let mut req = request(MssqlDataset::Cdc);
    req.budget.max_snapshot_rows = 1;
    let (mut source, trace) = self::source(rows, &req, Some(1));
    let description = source.describe().await.unwrap();
    assert_eq!(source.query_count(), 5);
    let records = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(records.len(), 1);
    assert!(matches!(
        &records[0],
        TelemetryRecord::Operational(row) if matches!(
            &row.body,
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlCdc(point)))
                if matches!(&point.data, MssqlCdcData::Status(status) if status.enabled == Some(true))
        )
    ));
    let header = description.observation.snapshot().unwrap();
    assert_eq!(header.records, 1);
    assert_eq!(header.sources[0].state, SourceState::Collected);
    for coverage in header.sources.iter().skip(1) {
        assert_eq!(coverage.state, SourceState::Unavailable);
        assert_eq!(coverage.records, 0);
        assert_eq!(coverage.stopped, Some(CollectionStop::RowLimit));
    }
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 8);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(
        !trace_sql(&trace)
            .iter()
            .any(|sql| sql.contains("FROM sys.dm_cdc_log_scan_sessions") || sql.contains("FROM sys.dm_cdc_errors"))
    );
    assert_eq!(trace.close_count(), 1);
}

#[tokio::test]
async fn change_feed_reuses_original_lifecycle_permissions_partial_tails_and_setup_budget() {
    let selected = request(MssqlDataset::ChangeFeed);
    let (mut source, trace) = source(cf_replies(), &selected, Some(1));
    let description = source.describe().await.unwrap();
    let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 12);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(
        description.observation.snapshot().unwrap().dataset,
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ChangeFeed))
    );
    assert_eq!(rows.len(), 3);
    for row in rows {
        let exported = export_roundtrip(&description, "change-feed-original", row);
        let TelemetryRecord::Operational(row) = exported.record else { unreachable!() };
        let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlChangeFeed(point))) = &row.body else {
            unreachable!()
        };
        assert!(description.accepts_change_capture_point(ChangeCapturePoint::ChangeFeed(point)));
    }
    assert_eq!(trace.close_count(), 1);
    assert!(!trace_sql(&trace).iter().any(|sql| sql.contains("sys.dm_cdc_")));

    for (state, performance, expected, skip_scans) in [
        (Val::Int(1), Val::Null, SourceState::Collected, false),
        (Val::Null, Val::Int(1), SourceState::Collected, false),
        (Val::Int(0), Val::Int(0), SourceState::Unavailable, true),
        (Val::Null, Val::Null, SourceState::Unavailable, true),
    ] {
        let mut rows = cf_replies();
        rows[3] = Ok(vec![replace(
            &cf_availability_row(),
            &[("has_database_state", state), ("has_database_performance_state", performance)],
        )]);
        if skip_scans {
            rows.drain(4..8);
        }
        let (mut source, _) = self::source(rows, &selected, Some(1));
        let d = source.describe().await.unwrap();
        drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        let _ = source.close().await;
        let h = d.observation.snapshot().unwrap();
        assert_eq!(h.sources[1].state, expected);
        assert_eq!(h.sources[2].state, expected);
    }

    let mut rows = cf_replies();
    rows[3] = Ok(vec![replace(&cf_availability_row(), &[("scan_layout", Val::Int(0))])]);
    rows.drain(4..6);
    let (mut source, _) = self::source(rows, &selected, Some(1));
    let d = source.describe().await.unwrap();
    drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    let _ = source.close().await;
    let h = d.observation.snapshot().unwrap();
    assert_eq!(h.sources[1].state, SourceState::Unavailable);
    assert_eq!(h.sources[2].records, 1);

    let mut rows = cf_replies();
    rows[5] = Err(ScriptError::Source(Error::new(ErrorCode::QueryFailed, "private native text")));
    let (mut source, _) = self::source(rows, &selected, Some(1));
    let d = source.describe().await.unwrap();
    let records = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    let _ = source.close().await;
    assert_eq!(d.observation.snapshot().unwrap().sources[1].state, SourceState::Unavailable);
    assert_eq!(records.len(), 2);

    let mut rows = cf_replies();
    rows[7] = Ok(vec![cf_error_row(); MAX_MSSQL_CHANGE_FEED_ERROR_ROWS + 1]);
    let (mut source, _) = self::source(rows, &selected, Some(1));
    let d = source.describe().await.unwrap();
    let retained = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(d.observation.snapshot().unwrap().sources[2].state, SourceState::Partial);
    assert_eq!(d.observation.snapshot().unwrap().sources[2].records, 64);
    assert_eq!(retained.len(), 66);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    let _ = source.close().await;

    for change in ["epoch", "role", "clock", "dbid"] {
        let mut rows = cf_replies();
        if change == "epoch" {
            rows[10] = Ok(vec![instance_epoch(101)]);
        } else {
            let row = rows[11].as_ref().unwrap()[0].clone();
            rows[11] = Ok(vec![replace(
                &row,
                &[match change {
                    "role" => ("updateability", Val::Text("READ_ONLY".into())),
                    "clock" => ("observed_at", Val::Text("2020-01-01T06:00:00.500Z".into())),
                    _ => ("selected_database_id", Val::Int(6)),
                }],
            )]);
        }
        let (mut source, _) = self::source(rows, &selected, Some(1));
        source.describe().await.unwrap();
        drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
        assert!(!matches!(source.finish().await, Ok(SourceCompletion::Verified)), "{change}");
        let _ = source.close().await;
    }

    let mut capped = selected.clone();
    capped.budget.max_queries = 12;
    let (mut source, _) = self::source(cf_replies(), &capped, Some(1));
    source.describe().await.unwrap();
    drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), 11);
    let _ = source.close().await;

    let mut too_small = selected;
    too_small.budget.max_queries = 1;
    let (driver, _) = scripted::provider("fixture.invalid", 1433, Some(1), vec![]).unwrap();
    assert!(MssqlBinding(driver).telemetry_source(culprit_core::TelemetryRequest::Ordinary(&too_small)).is_err());
}
