use super::{Reader as HeldReader, *};
use crate::{
    activity::current_request_work::tests::{self as native, Io},
    read::ReadError,
    resources::test_support::{FakeRead, replace},
    value::Val,
};
use culprit_model::{Error, ErrorCode};
use culprit_protocol::{CollectionStop, request_work::NativeRequestOrigin};
use std::sync::atomic::Ordering;

type Reader<R> = HeldReader<R, NativeRequestOrigin>;

fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    bounded("mssql.current-request-work", requested)
}

fn with_io(io: Io, origin: NativeRequestOrigin, budget: &CollectionBudget) -> Reader<Io> {
    let options = ReadOptions { budget: bounded_budget(budget), identity: IdentityDetail::Endpoint };
    let activity = ActivityReader::new(io, options, "fixture.invalid".into(), 1433);
    Reader::new(activity, origin)
}

fn default_budget() -> CollectionBudget {
    CollectionBudget { max_queries: 11, ..Default::default() }
}

#[tokio::test]
async fn native_frozen_reader_reuses_held_reader_on_writable_and_readable_roles() {
    for writable in [true, false] {
        let origin = native::native_origin_for_role(writable).await;
        let mut replies = native::replies();
        for rows in replies.iter_mut().flatten() {
            for row in rows {
                *row = replace(
                    row,
                    &[("updateability", Val::Text(if writable { "READ_WRITE" } else { "READ_ONLY" }.into()))],
                );
            }
        }
        let io = native::io(replies);
        let trace = io.trace.clone();
        let mut reader = with_io(io, origin, &default_budget());
        let frame = reader.observe().await.unwrap();
        assert_eq!(frame.observations.len(), 1);
        assert!(reader.verify().await.unwrap());
        assert_eq!(reader.query_count(), 10);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.closes.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn strict_total_caller_cannot_spend_the_reserved_setup_slot_on_final_identity_work() {
    let mut budget = default_budget();
    budget.max_queries = 10;
    let limit = ReadSession::budget_after_setup(budget.clone()).unwrap().max_queries;
    let mut io = native::io(native::replies());
    io.inner = FakeRead::new(native::replies()).with_query_limit(limit);
    let trace = io.trace.clone();
    let mut reader = with_io(io, native::native_origin().await, &budget);
    let error = reader.observe().await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
    assert_eq!(reader.query_count(), 9);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.closes.load(Ordering::SeqCst), 1);
    let bounded = bounded_budget(&CollectionBudget::upper_limits());
    assert_eq!(
        (bounded.max_queries, bounded.max_snapshot_rows, bounded.statement_timeout_ms, bounded.total_timeout_ms),
        (11, 1, 1000, 5000)
    );
}

#[tokio::test]
async fn cancellation_failure_and_unconfirmed_close_keep_the_original_owner_and_dispatch_no_retry() {
    let origin = native::native_origin().await;
    for stop in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed] {
        let mut replies = native::replies();
        replies[4] = Err(ReadError::Stopped(stop));
        let io = native::io(replies);
        let trace = io.trace.clone();
        let mut reader = with_io(io, origin.clone(), &default_budget());
        let error = reader.observe().await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), stop);
        let count = reader.query_count();
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert!(!reader.verify().await.unwrap());
        assert_eq!(reader.query_count(), count);
        assert_eq!(trace.closes.load(Ordering::SeqCst), 1);
    }
    let mut io = native::io(native::replies());
    io.inner = FakeRead::new(native::replies()).pause_on_query(4);
    io.inner.shutdown = SourceShutdown::Unconfirmed;
    let trace = io.trace.clone();
    let mut reader = with_io(io, origin, &default_budget());
    assert!(tokio::time::timeout(std::time::Duration::from_millis(1), reader.observe()).await.is_err());
    assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
    assert!(!reader.verify().await.unwrap());
    assert_eq!(trace.closes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn cache_native_error_stops_before_a_retired_owner_can_require_replacement_setup_or_publish() {
    let origin = native::native_origin().await;
    for cache_endpoint in [4, 5] {
        for code in [ErrorCode::PermissionDenied, ErrorCode::QueryFailed, ErrorCode::Unsupported] {
            let mut replies = native::replies();
            replies[cache_endpoint] = Err(ReadError::Source(Error::new(code, "controlled native cache failure")));
            let io = native::io(replies);
            let trace = io.trace.clone();
            let mut reader = with_io(io, origin.clone(), &default_budget());
            assert_eq!(reader.observe().await.err().unwrap().code, code);
            assert!(trace.retired_after_error.load(Ordering::SeqCst));
            let expected_reads = cache_endpoint as u32 + 1;
            assert_eq!(reader.query_count(), expected_reads);
            assert!(trace.calls.lock().unwrap().last().unwrap().contains("FROM sys.dm_exec_query_stats stats"));
            assert!(!reader.verify().await.unwrap());
            assert_eq!(reader.close().await, SourceShutdown::Quiescent);
            assert_eq!(trace.closes.load(Ordering::SeqCst), 1);
            assert_eq!(reader.query_count(), expected_reads);
            assert_eq!(trace.calls.lock().unwrap().len(), expected_reads as usize);
            assert_eq!(trace.reads_requiring_replacement.load(Ordering::SeqCst), 0);
        }
    }
}

pub(super) async fn script(read: &CaptureRead, server: Server) -> Captured {
    const AT: &str = "2020-01-01T06:00:00Z";
    let origin = native::origin_on(&owner(server).await, None);
    let session = server.answering(vec![
        (&["work_elapsed_ms"], vec![native::point(AT)]),
        (&["sys.dm_exec_query_stats"], vec![native::cache(AT, 4)]),
    ]);
    capture(read, origin, session, |frame| vec![frame.coverage.source.clone()]).await
}
