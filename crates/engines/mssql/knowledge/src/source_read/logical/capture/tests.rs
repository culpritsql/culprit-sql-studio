//! What the question after a compile wait keeps of the rows that SQL Server sends, and what it says about the others.
use super::*;
use crate::{
    activity::reads::{IdentityDetail, held::database_context},
    local_source,
    query_store::reads::fixture::compilation_row,
    resources::reads::history::fixture::latest_row,
    row::{Val, replace},
    session::{StreamDeclaration, scripted::FakeRead},
};

const HOST: &str = "fixture.invalid";
const PORT: u16 = 1433;

fn authority(at: &str) -> NativeRow {
    replace(&database_context::fixture::row(5), &[("observed_at", Val::Text(at.into()))])
}

fn owner() -> NativeSourceReadScope {
    let row = authority("2020-01-01T08:01:00Z");
    let context = local_source::decode(&row, HOST, PORT, IdentityDetail::AzureDatabase, None, None).unwrap();
    NativeSourceReadScope::from_context(&context.completed(&context).unwrap()).unwrap()
}

struct Kept {
    rows: usize,
    limit: usize,
    /// `None` when Query Store recorded nothing, so that there is no answer.
    complete: Option<bool>,
}

/// Query Store recorded so many queries in the last hour, and reports this state after the read.
async fn after_a_compile_wait(recorded: usize, state: &str, max_snapshot_rows: u32) -> Kept {
    let one = |name, value| vec![NativeRow::of(&[(name, value)])];
    let clock =
        |at: &str| vec![NativeRow::of(&[("observed_at", Val::Text(at.into())), ("metadata_visibility", Val::Int(1))])];
    let calm = || {
        let idle = ["avg_instance_cpu_percent", "max_worker_percent", "avg_data_io_percent", "avg_log_write_percent"];
        vec![replace(&latest_row("2020-01-01T06:01:30Z"), &idle.map(|name| (name, Val::Float(10.0))))]
    };
    let mut io = FakeRead::new(vec![
        Ok(one("edition", Val::Int(5))),
        Ok(vec![authority("2020-01-01T08:01:00Z")]),
        Ok(clock("2020-01-01T08:01:00Z")),
        Ok(calm()),
        Ok(calm()),
        Ok(one("actual_state_desc", Val::Text(state.into()))),
        Ok(clock("2020-01-01T08:01:01Z")),
        Ok(vec![authority("2020-01-01T08:01:01Z")]),
    ]);
    let budget = CollectionBudget { max_snapshot_rows, ..CollectionBudget::default() };
    let focus = Some(LogicalFocus { owner: owner(), query_id: None });
    let read = LogicalRead::QueryCompilation;
    let mut capture = LogicalCapture::new(read, &budget, focus, HOST.into(), PORT, SnapshotPurpose::Dataset);
    capture.describe(&mut io).await.unwrap();
    let query = capture.begin(&mut io).await.unwrap().unwrap();
    assert!(query.parameters.is_empty() && query.sql.contains("TOP (21) "), "{}", query.sql);

    let sent = (0..recorded.min(query.row_limit))
        .map(|id| replace(&compilation_row(), &[("query_id", Val::Int(id as i64 + 1))]))
        .collect::<Vec<_>>();
    let rows = sent.chunks(8).map(|batch| capture.decode(batch).unwrap().len()).sum();
    let recheck = capture.recheck(&mut io).await.unwrap();
    assert!(recheck.unchanged);
    let complete = match recheck.scopes.as_slice() {
        [SnapshotScope::Available { complete, error_code: None, .. }] => Some(*complete),
        [SnapshotScope::Unavailable { error_code: ErrorCode::Unsupported, .. }] => None,
        _ => panic!("one source"),
    };
    Kept { rows, limit: query.row_limit, complete }
}

#[tokio::test]
async fn a_busy_query_store_answers_with_the_first_twenty_queries() {
    for (recorded, rows, complete) in [(3, 3, true), (20, 20, true), (21, 20, false), (257, 20, false)] {
        let kept = after_a_compile_wait(recorded, "READ_WRITE", 256).await;
        assert_eq!((kept.rows, kept.limit, kept.complete), (rows, 21, Some(complete)), "{recorded}");
    }
}

#[tokio::test]
async fn a_smaller_budget_keeps_fewer_queries_and_says_that_there_are_more() {
    for (recorded, rows, complete) in [(5, 5, true), (6, 5, false)] {
        let kept = after_a_compile_wait(recorded, "READ_WRITE", 5).await;
        assert_eq!((kept.rows, kept.complete), (rows, Some(complete)), "{recorded}");
    }
}

#[tokio::test]
async fn an_hour_without_a_query_is_an_answer_only_while_query_store_records() {
    for (state, complete) in [
        ("READ_WRITE", Some(true)),
        ("READ_CAPTURE_SECONDARY", Some(true)),
        ("READ_ONLY", None),
        ("OFF", None),
        ("ERROR", None),
    ] {
        assert_eq!(after_a_compile_wait(0, state, 256).await.complete, complete, "{state}");
    }
}

#[tokio::test]
async fn queries_from_before_query_store_stopped_are_kept_as_a_part() {
    let kept = after_a_compile_wait(3, "READ_ONLY", 256).await;
    assert_eq!((kept.rows, kept.complete), (3, Some(false)));
}
