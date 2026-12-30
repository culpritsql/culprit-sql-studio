use super::*;
use crate::resources::test_support::refusal;
use culprit_mssql_knowledge::operations::change_feed::MAX_MSSQL_CHANGE_FEED_ERROR_ROWS;

fn native_replies() -> Vec<ReadResult<Vec<Rec>>> {
    let mut rows = replies();
    rows[3] = Ok(vec![culprit_mssql_knowledge::operations::reads::change_feed::fixture::availability_row()]);
    rows[5] = Ok(vec![culprit_mssql_knowledge::operations::reads::change_feed::fixture::scan_row()]);
    rows[7] = Ok(vec![culprit_mssql_knowledge::operations::reads::change_feed::fixture::error_row()]);
    rows
}

#[tokio::test]
async fn change_feed_reuses_original_lifecycle_twelve_reads_plus_one_reserved_setup_and_distinct_sources() {
    let (mut reader, trace) = reader_with_replies(
        native_replies(),
        MssqlChangeCaptureFamily::ChangeFeed,
        &CollectionBudget::default(),
        Some(1),
    );
    let frame = reader.observe().await.unwrap();
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.query_count(), 12);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert!(matches!(frame.family, MssqlChangeCaptureFamily::ChangeFeed));
    assert_eq!(frame.records.len(), 3);
    assert!(frame.records.iter().all(|row| matches!(row, ChangeCaptureRecord::ChangeFeed(_))));
    assert_eq!(trace.closed.load(Ordering::SeqCst), 1);
    let calls = trace.calls.lock().unwrap();
    assert!(!calls.iter().any(|(sql, _)| sql.contains("sys.dm_cdc_")));
    assert_eq!(bounded_budget(&CollectionBudget::upper_limits()).max_queries, 13);
}

#[tokio::test]
async fn either_native_permission_admits_and_unknown_denied_or_missing_layout_does_not_claim_empty() {
    for (state, performance, expected, skip_scans) in [
        (Val::Int(1), Val::Null, SourceState::Collected, false),
        (Val::Null, Val::Int(1), SourceState::Collected, false),
        (Val::Int(0), Val::Int(0), SourceState::Unavailable, true),
        (Val::Null, Val::Null, SourceState::Unavailable, true),
    ] {
        let mut rows = native_replies();
        rows[3] = Ok(vec![replace(
            &culprit_mssql_knowledge::operations::reads::change_feed::fixture::availability_row(),
            &[("has_database_state", state), ("has_database_performance_state", performance)],
        )]);
        if skip_scans {
            rows.drain(4..8);
        }
        let (mut reader, _) =
            reader_with_replies(rows, MssqlChangeCaptureFamily::ChangeFeed, &CollectionBudget::default(), Some(1));
        let frame = reader.observe().await.unwrap();
        assert!(reader.verify().await.unwrap());
        let _ = reader.close().await;
        assert_eq!(frame.sources[1].state, expected);
        assert_eq!(frame.sources[2].state, expected);
    }
    let mut rows = native_replies();
    rows[3] = Ok(vec![replace(
        &culprit_mssql_knowledge::operations::reads::change_feed::fixture::availability_row(),
        &[("scan_layout", Val::Int(0))],
    )]);
    rows.drain(4..6);
    let (mut reader, _) =
        reader_with_replies(rows, MssqlChangeCaptureFamily::ChangeFeed, &CollectionBudget::default(), Some(1));
    let frame = reader.observe().await.unwrap();
    assert!(reader.verify().await.unwrap());
    let _ = reader.close().await;
    assert_eq!(frame.sources[1].state, SourceState::Unavailable);
    assert_eq!(frame.sources[2].records, 1);
}

#[tokio::test]
async fn independent_completed_scan_error_partial_tail_and_native_owner_or_clock_changes_remain_distinct() {
    let mut rows = native_replies();
    rows[5] = Err(refusal(ErrorCode::QueryFailed, 208));
    let (mut reader, _) =
        reader_with_replies(rows, MssqlChangeCaptureFamily::ChangeFeed, &CollectionBudget::default(), Some(1));
    let frame = reader.observe().await.unwrap();
    assert!(reader.verify().await.unwrap());
    let _ = reader.close().await;
    assert_eq!(frame.sources[1].state, SourceState::Unavailable);
    assert_eq!(frame.records.len(), 2);

    let mut rows = native_replies();
    rows[7] = Ok(vec![
        culprit_mssql_knowledge::operations::reads::change_feed::fixture::error_row();
        MAX_MSSQL_CHANGE_FEED_ERROR_ROWS + 1
    ]);
    let (mut reader, _) =
        reader_with_replies(rows, MssqlChangeCaptureFamily::ChangeFeed, &CollectionBudget::default(), Some(1));
    let frame = reader.observe().await.unwrap();
    assert_eq!(frame.sources[2].state, SourceState::Partial);
    assert_eq!(frame.sources[2].records, 64);
    assert_eq!(frame.records.len(), 66);
    assert!(reader.verify().await.unwrap());
    let _ = reader.close().await;

    for change in ["epoch", "role", "clock", "dbid"] {
        let mut rows = native_replies();
        if change == "epoch" {
            rows[10] = Ok(vec![crate::instance::test_support::epoch(101)]);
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
        let (mut reader, _) =
            reader_with_replies(rows, MssqlChangeCaptureFamily::ChangeFeed, &CollectionBudget::default(), Some(1));
        reader.observe().await.unwrap();
        assert!(!matches!(reader.verify().await, Ok(true)), "{change}");
        let _ = reader.close().await;
    }
}

/// No page of the documentation says whether a readable copy has these rows. CDC's says that it has none.
#[tokio::test]
async fn a_readable_copy_is_asked_for_the_change_feed_and_no_rows_there_prove_nothing() {
    for (role, state) in [("READ_WRITE", SourceState::Empty), ("READ_ONLY", SourceState::Partial)] {
        let mut rows = native_replies();
        for index in [2, 11] {
            let database = rows[index].as_ref().unwrap()[0].clone();
            rows[index] = Ok(vec![replace(&database, &[("updateability", Val::Text(role.into()))])]);
        }
        (rows[5], rows[7]) = (Ok(vec![]), Ok(vec![]));
        let (mut reader, _) =
            reader_with_replies(rows, MssqlChangeCaptureFamily::ChangeFeed, &CollectionBudget::default(), Some(1));
        let frame = reader.observe().await.unwrap();
        assert_eq!([&frame.sources[1].state, &frame.sources[2].state], [&state, &state], "{role}");
        assert!(reader.verify().await.unwrap());
        let _ = reader.close().await;
    }
}

#[tokio::test]
async fn source_caller_total_reserves_setup_and_cannot_fund_the_final_native_guard() {
    let mut requested = CollectionBudget { max_queries: 12, ..Default::default() };
    let budget = ReadSession::budget_after_setup(bounded_budget(&requested)).unwrap();
    assert_eq!(budget.max_queries, 11);
    let trace = Arc::new(Trace::default());
    let native = FakeRead::new(native_replies()).with_query_limit(budget.max_queries);
    let mut reader = FrozenReader::bind(
        Reader { native, trace: trace.clone(), generation: Some(1) },
        declaration(MssqlChangeCaptureFamily::ChangeFeed, bounded_budget(&requested)),
    );
    reader.observe().await.unwrap();
    assert!(reader.verify().await.is_err());
    assert_eq!(reader.query_count(), 11);
    let _ = reader.close().await;
    requested.max_queries = 1;
    assert!(ReadSession::budget_after_setup(bounded_budget(&requested)).is_err());
}
