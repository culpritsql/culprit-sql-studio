use super::{Reader as HeldReader, *};
use crate::activity::current_execution_profile::tests as native;
use crate::read::ReadError;
use crate::resources::test_support::{FakeRead, replace};
use crate::value::Val;
use culprit_mssql_knowledge::request_work::execution_profile::NativeExecutionFocus;
use culprit_protocol::CollectionStop;
use std::sync::atomic::Ordering;

type Reader<R> = HeldReader<R, NativeExecutionFocus>;

fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    bounded("mssql.current-execution-profile", requested)
}

fn with_io<R: NativeRead + 'static>(io: R, focus: NativeExecutionFocus, budget: &CollectionBudget) -> Reader<R> {
    let options = ReadOptions { budget: bounded_budget(budget), identity: IdentityDetail::Endpoint };
    let reader = ActivityReader::new(io, options, "fixture.invalid".into(), 1433);
    Reader::new(reader, focus)
}

#[tokio::test]
async fn exact_frozen_original_verify_reuses_completed_final_proof_without_extra_native_work() {
    let io = culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::io(native::replies());
    let trace = io.trace.clone();
    let mut reader = with_io(io, native::native_focus().await, &CollectionBudget::default());
    let point = reader.observe().await.unwrap();
    assert!(point.is_valid());
    assert_eq!(reader.query_count(), 15);
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.query_count(), 15);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.closes.load(Ordering::SeqCst), 1);
    assert_eq!(trace.reads_requiring_replacement.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn stricter_total_caller_cannot_spend_setup_allowance_on_final_identity_or_expand_declared_profile() {
    let budget = CollectionBudget { max_queries: 15, ..CollectionBudget::default() };
    let reader_limit = ReadSession::budget_after_setup(budget.clone()).unwrap().max_queries;
    let mut io = culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::io(native::replies());
    io.inner = FakeRead::new(native::replies()).with_query_limit(reader_limit);
    let trace = io.trace.clone();
    let mut reader = with_io(io, native::native_focus().await, &budget);
    let error = reader.observe().await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
    assert_eq!(reader.query_count(), 14);
    assert!(!reader.verify().await.unwrap());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.closes.load(Ordering::SeqCst), 1);
    let bounded = bounded_budget(&CollectionBudget::upper_limits());
    assert_eq!(
        (bounded.max_queries, bounded.max_snapshot_rows, bounded.statement_timeout_ms, bounded.total_timeout_ms),
        (16, 1024, 1000, 5000)
    );
}

#[tokio::test]
async fn cancellation_deadline_native_failure_and_unconfirmed_shutdown_publish_no_point() {
    let focus = native::native_focus().await;
    for stop in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed] {
        let mut replies = native::replies();
        replies[7] = Err(ReadError::Stopped(stop));
        let io = culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::io(replies);
        let trace = io.trace.clone();
        let mut reader = with_io(io, focus.clone(), &CollectionBudget::default());
        let error = reader.observe().await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert_eq!(reader.query_count(), 8);
        assert!(!reader.verify().await.unwrap());
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.closes.load(Ordering::SeqCst), 1);
    }
    let mut io = culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::io(native::replies());
    io.inner = FakeRead::new(native::replies()).pause_on_query(7);
    io.inner.shutdown = SourceShutdown::Unconfirmed;
    let trace = io.trace.clone();
    let mut reader = with_io(io, focus, &CollectionBudget::default());
    assert!(tokio::time::timeout(std::time::Duration::from_millis(1), reader.observe()).await.is_err());
    assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
    assert!(!reader.verify().await.unwrap());
    assert_eq!(trace.closes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn retry_failure_retires_the_completed_point_before_another_native_read() {
    let mut io = culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::io(native::replies());
    io.inner = FakeRead::new(native::replies()).with_query_limit(15);
    let mut reader = with_io(io, native::native_focus().await, &CollectionBudget::default());
    reader.observe().await.unwrap();
    assert!(reader.verify().await.unwrap());
    assert!(reader.observe().await.is_err());
    assert!(!reader.verify().await.unwrap());
    assert_eq!(reader.query_count(), 15);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

pub(super) async fn script(read: &CaptureRead, server: Server) -> Captured {
    const AT: &str = "2020-01-01T06:00:00Z";
    let focus =
        native::focus_on(culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::origin_on(
            &owner(server).await,
            None,
        ));
    let now = |row| {
        let times = [("observed_at", Val::Text(AT.into())), ("profiles_observed_from", Val::Text(AT.into()))];
        server.reports(&replace(&row, &times))
    };
    let plan = culprit_mssql_knowledge::activity::reads::held::current_execution_profile_fixture::cache(AT, 4);
    let module = culprit_mssql_knowledge::plan_cache::reads::relational_inputs::fixture::binding_row(
        &crate::cached_statements::context(&plan).unwrap(),
    );
    let session = server.answering(vec![
        (&["AS metadata_visibility"], vec![now(native::layout(true, true))]),
        (
            &["FROM sys.dm_exec_query_profiles p"],
            vec![
                now(native::profile(1, 1)),
                now(native::profile(2, 9)),
                now(culprit_mssql_knowledge::activity::reads::held::current_execution_profile_fixture::guard()),
            ],
        ),
        (&["worker.worker_address=task.worker_address"], vec![now(native::task(AT, 1)), now(native::task(AT, 2))]),
        (&["sys.dm_exec_query_stats"], vec![plan]),
        (&["@plans xml"], vec![module]),
        (
            &["work_elapsed_ms"],
            vec![now(culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::point(AT))],
        ),
    ]);
    // The frame names no source. The capture that is made of it does.
    let source = culprit_mssql_knowledge::request_work::execution_profile::CURRENT_EXECUTION_PROFILE_SOURCE;
    capture(read, focus, session, |_| vec![source.into()]).await
}
