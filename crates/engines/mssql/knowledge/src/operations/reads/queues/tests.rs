use super::{fixture::row, *};
use crate::{
    row::{Val, replace},
    scan::areas::queues::{collect_queues, record_application_result},
    session::scripted::FakeRead,
};
use culprit_model::Counter;
use culprit_model::{Coverage, SourceState};
use culprit_protocol::{CollectionStop, SourceShutdown};

#[tokio::test]
async fn queue_gauges_keep_exact_counts_native_units_thresholds_and_unknown_wait_duration() {
    for kind in KINDS {
        let queued = replace(&row(), &[("confirmed_count", Val::Int(9_007_199_254_740_993))]);
        let mut reader = FakeRead::new(vec![Ok(vec![queued])]);
        let sample = read(&mut reader, kind).await.unwrap();
        assert_eq!(sample.count, Counter::new(9_007_199_254_740_993));
        assert_eq!(sample.kind, kind);
        assert_eq!(sample.scope, MeasurementScope::Database);
        assert_eq!(sample.longest_wait_ms, None);
        assert_eq!(sample.minimum_wait_ms, minimum_wait_ms(kind));
        assert!(sample.attribution_complete());
        assert!(sample.is_valid());
    }
}
#[tokio::test]
async fn a_failed_or_missing_aggregate_never_becomes_an_observed_zero_queue() {
    for replies in [
        Ok(vec![]),
        Ok(vec![row(), row()]),
        Ok(vec![replace(&row(), &[("confirmed_count", Val::Null)])]),
        Ok(vec![replace(&row(), &[("confirmed_count", Val::Float(1.0))])]),
        Ok(vec![replace(&row(), &[("unattributed_count", Val::Int(-1))])]),
        Ok(vec![replace(&row(), &[("longest_wait_ms", Val::Int(100))])]),
        Ok(vec![replace(&row(), &[("unattributed_longest_wait_ms", Val::Int(100))])]),
        Err(ReadError::Stopped(CollectionStop::TimedOut)),
    ] {
        let mut reader = FakeRead::new(vec![replies]);
        let result = read(&mut reader, QueueKind::WorkerTasks).await;
        assert!(result.is_err());
        let mut coverage = Coverage::default();
        assert!(record_application_result(&mut coverage, QueueKind::WorkerTasks, result).is_none());
        assert_eq!(coverage.outcomes()[0].state, SourceState::Unavailable);
        assert_eq!(reader.calls.len(), 1, "failures are not retried or converted to empty reads");
    }
}
#[tokio::test]
async fn unattributed_work_does_not_establish_a_clean_database_queue() {
    for confirmed in [0, 1] {
        let queued = replace(&row(), &[("confirmed_count", Val::Int(confirmed)), ("unattributed_count", Val::Int(2))]);
        let mut reader = FakeRead::new(vec![Ok(vec![queued])]);
        let sample = read(&mut reader, QueueKind::MemoryGrants).await.unwrap();
        assert!(!sample.attribution_complete());
        let mut coverage = Coverage::default();
        let signal = record_application_result(&mut coverage, QueueKind::MemoryGrants, Ok(sample));
        assert_eq!(
            signal.is_some(),
            confirmed > 0,
            "confirmed positive work remains evidence; unknown scope is not healthy zero"
        );
        assert_eq!(coverage.outcomes()[0].state, SourceState::Partial);
        assert!(coverage.outcomes()[0].reason.is_some());
    }
    let mut reader = FakeRead::new(vec![Ok(vec![row()])]);
    let sample = read(&mut reader, QueueKind::MemoryGrants).await.unwrap();
    let mut coverage = Coverage::default();
    assert!(record_application_result(&mut coverage, QueueKind::MemoryGrants, Ok(sample)).is_some());
    assert_eq!(coverage.outcomes()[0].state, SourceState::Collected);
}
/// A server without a free worker lets nobody in, so nobody can look there.
#[tokio::test]
async fn a_new_connection_that_waits_for_a_worker_is_counted_with_its_wait() {
    let waiting = [("unattributed_count", Val::Int(3)), ("unattributed_longest_wait_ms", Val::Int(40_000))];
    let mut reader = FakeRead::new(vec![Ok(vec![replace(&row(), &waiting)])]);
    let sample = read(&mut reader, QueueKind::WorkerTasks).await.unwrap();
    assert_eq!((sample.count.get(), sample.unattributed_count.get()), (0, 3));
    assert_eq!(sample.longest_of_everybody_ms(), Some(Counter::new(40_000)));
    let sql = |kind: &str| kind.split_whitespace().collect::<Vec<_>>().join(" ");
    let without_session = "p.session_id IS NULL OR p.session_id > 0";
    assert_eq!(reader.calls.len(), 1, "one statement counts everybody");
    assert!(sql(&reader.calls[0].sql).contains(without_session));
    assert!(!sql(MEMORY).contains("session_id IS NULL") && !sql(COMPILATION).contains("session_id IS NULL"));
}
/// Hundreds of sessions behind one lock are what uses up the workers, and just then the view of the waiting tasks is slow.
#[test]
fn a_task_without_a_worker_is_found_without_the_slow_view() {
    let sql = workers();
    let place = |text: &str| sql.find(text).unwrap_or_else(|| panic!("{text} in {sql}"));
    let found = place("FROM sys.dm_os_tasks t WHERE t.worker_address IS NULL AND t.task_state=N'PENDING';");
    let asked = place("IF EXISTS(SELECT 1 FROM @pending)\nBEGIN");
    let view = place("FROM sys.dm_os_waiting_tasks WHERE wait_type=N'THREADPOOL'");
    let second_look = place("ELSE\n BEGIN\n  WAITFOR DELAY '00:00:00.100';");
    assert!(found < asked && asked < view && view < second_look && second_look < place("SELECT COUNT_BIG("));
    assert!(sql.contains("(p.wait_ms IS NULL OR p.wait_ms>=@P1)"), "an unknown time isn't a short one: {sql}");
}

/// Two looks say that they still wait, and not since when.
#[tokio::test]
async fn tasks_that_wait_for_an_unknown_time_are_counted() {
    let waiting = [("confirmed_count", Val::Int(2)), ("unattributed_count", Val::Int(3))];
    let mut reader = FakeRead::new(vec![Ok(vec![replace(&row(), &waiting)])]);
    let sample = read(&mut reader, QueueKind::WorkerTasks).await.unwrap();
    assert_eq!((sample.count.get(), sample.unattributed_count.get()), (2, 3));
    assert_eq!(sample.longest_of_everybody_ms(), None);
}

#[tokio::test]
async fn native_wait_threshold_is_part_of_the_measurement_not_an_invented_zero_or_request_count() {
    for (kind, accepted) in
        [(QueueKind::MemoryGrants, true), (QueueKind::WorkerTasks, false), (QueueKind::CompilationRequests, false)]
    {
        let queued = replace(&row(), &[("confirmed_count", Val::Int(1)), ("longest_wait_ms", Val::Int(50))]);
        let mut reader = FakeRead::new(vec![Ok(vec![queued])]);
        assert_eq!(read(&mut reader, kind).await.is_ok(), accepted);
    }
}

#[tokio::test]
async fn compilation_admission_counts_requests_in_this_database_separately_from_execution_grants() {
    let queued = replace(&row(), &[("confirmed_count", Val::Int(2)), ("longest_wait_ms", Val::Int(4000))]);
    let mut reader = FakeRead::new(vec![Ok(vec![queued])]);
    let sample = read(&mut reader, QueueKind::CompilationRequests).await.unwrap();
    assert_eq!(sample.minimum_wait_ms, 1000);
    assert_eq!(sample.scope, MeasurementScope::Database);
    assert_eq!(sample.longest_wait_ms, Some(Counter::new(4000)));
    let query = &reader.calls[0];
    assert!(query.sql.contains("RESOURCE_SEMAPHORE_QUERY_COMPILE"));
    assert!(query.sql.contains("r.database_id=DB_ID()"));
    assert!(!query.sql.contains("sys.dm_exec_query_memory_grants"));
    assert!(matches!(query.parameters.as_slice(), [SqlParameter::Integer(1000)]));
    let signal = record_application_result(&mut Coverage::default(), sample.kind, Ok(sample)).unwrap();
    assert_eq!(signal.key, culprit_model::resources::signal_id::COMPILATION_WAITING);
    assert_eq!(signal.measurement_scope, Some(MeasurementScope::Database));
}

#[tokio::test]
async fn an_unconfirmed_queue_reader_discards_all_fresh_gauges_and_marks_each_source_unavailable() {
    for shutdown in [SourceShutdown::Quiescent, SourceShutdown::Unconfirmed] {
        let mut reader = FakeRead::new(KINDS.iter().map(|_| Ok(vec![row()])).collect());
        reader.shutdown = shutdown;
        let mut coverage = Coverage::default();
        let signals = collect_queues(reader, "fixture permission hint".into(), &mut coverage).await;
        if shutdown == SourceShutdown::Unconfirmed {
            assert!(signals.is_empty(), "uncertain native work cannot establish even a healthy zero queue");
            assert!(coverage.outcomes().iter().all(|source| source.state == SourceState::Unavailable));
        } else {
            assert_eq!(signals.len(), KINDS.len());
            assert!(coverage.outcomes().iter().all(|source| source.state == SourceState::Collected));
        }
    }
}

#[tokio::test]
async fn terminal_queue_failure_does_not_dispatch_sibling_queries() {
    for stop in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::QueryLimit] {
        let reader = FakeRead::new(vec![Err(ReadError::Stopped(stop))]);
        let mut coverage = Coverage::default();
        let signals = collect_queues(reader, "fixture permission hint".into(), &mut coverage).await;
        assert!(signals.is_empty());
        assert_eq!(coverage.outcomes().len(), KINDS.len());
        assert!(coverage.outcomes().iter().all(|source| source.state == SourceState::Unavailable));
    }
}
