use super::super::*;
use crate::resources::test_support::refusal;
use crate::telemetry::frozen::tests::{Scripted, scripted};
use crate::{
    instance::test_support::{epoch, metadata},
    resources::test_support::{FakeRead, replace},
    value::Val,
};
use culprit_mssql_knowledge::resources::processor_capture::{
    ProcessorPopulation,
    ProcessorRead::{self, ProcessCpu},
};
use std::sync::atomic::Ordering;

fn budget(total: u32) -> CollectionBudget {
    CollectionBudget { max_queries: total, ..super::super::shared_tests::budget() }
}
fn capture(io: FakeRead, subject: &CollectionSubject, caller: &CollectionBudget) -> Result<Scripted<ProcessorRead>> {
    scripted("mssql.process-cpu", io, ProcessCpu, subject, caller, None)
}
pub(in crate::telemetry) fn replies() -> Vec<crate::read::ReadResult<Vec<crate::value::Rec>>> {
    vec![
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![super::super::tests::clock(false, "2020-01-01T06:00:00Z")]),
        Ok(vec![culprit_mssql_knowledge::resources::reads::processors::fixture::row()]),
        Ok(vec![culprit_mssql_knowledge::resources::reads::processors::cpu::native::fixture::pool_row()]),
        Ok(vec![culprit_mssql_knowledge::resources::reads::processors::cpu::native::fixture::history_row()]),
        Ok(vec![super::super::tests::clock(false, "2020-01-01T06:00:01Z")]),
        Ok(vec![replace(&metadata(), &[("observed_at", Val::Text("2020-01-01T06:00:02Z".into()))])]),
        Ok(vec![epoch(100)]),
    ]
}
fn source(total: u32, replies: Vec<crate::read::ReadResult<Vec<crate::value::Rec>>>) -> Scripted<ProcessorRead> {
    capture(FakeRead::new(replies).with_generation(1), &super::super::shared_tests::subject(), &budget(total)).unwrap()
}
#[tokio::test]
async fn explicit_cpu_profile_pays_nine_original_queries_plus_setup_and_keeps_independent_native_populations() {
    let mut source = source(10, replies());
    let frame = source.observe().await.unwrap();
    assert!(frame.context.is_valid());
    assert_eq!(frame.sources.len(), 3);
    assert!(frame.sources.iter().all(|source| source.state == SourceState::Collected));
    assert_eq!(frame.populations.iter().map(ProcessorPopulation::record_count).sum::<usize>(), 7);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count() + ReadSession::SESSION_SETUP_QUERIES, 10);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn tighter_caller_cannot_spend_setup_or_omit_the_final_native_identity() {
    let mut source = source(9, replies());
    source.observe().await.unwrap();
    assert_eq!(CollectionStop::from_error(&source.verify().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), 8);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let caller = CollectionBudget {
        max_queries: 6,
        max_snapshot_rows: 3,
        page_rows: 2,
        page_bytes: 512,
        total_bytes: 1024,
        statement_timeout_ms: 250,
        total_timeout_ms: 1000,
        ..Default::default()
    };
    let actual = ProcessCpu.budget(&caller);
    assert_eq!(actual, caller);
}
#[tokio::test]
async fn denied_cpu_family_preserves_original_totals_and_other_population_without_healthy_zero() {
    for index in [4, 5] {
        let mut rows = replies();
        rows[index] = Err(refusal(ErrorCode::PermissionDenied, 300));
        let mut source = source(10, rows);
        let frame = source.observe().await.unwrap();
        assert_eq!(frame.sources[index - 3].state, SourceState::Unavailable);
        assert_eq!(frame.sources[0].state, SourceState::Collected);
        assert!(frame.populations.iter().map(ProcessorPopulation::record_count).sum::<usize>() > 0);
        assert!(source.verify().await.unwrap());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn socket_process_or_backward_final_clock_refuses_and_unknown_socket_stops_before_native_data() {
    for (field, value) in [("process_id", Val::Int(43)), ("observed_at", Val::Text("2020-01-01T06:00:00Z".into()))] {
        let mut rows = replies();
        rows[7] = Ok(vec![replace(&metadata(), &[(field, value)])]);
        let mut source = source(10, rows);
        source.observe().await.unwrap();
        assert!(!source.verify().await.unwrap());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    let mut changed =
        capture(FakeRead::new(replies()).with_generation(1), &super::super::shared_tests::subject(), &budget(10))
            .unwrap();
    changed.observe().await.unwrap();
    changed.trace.retired.store(true, Ordering::SeqCst);
    assert!(!changed.verify().await.unwrap());
    assert_eq!(changed.close().await, SourceShutdown::Quiescent);
    let mut unknown =
        capture(FakeRead::new(replies()).without_generation(), &super::super::shared_tests::subject(), &budget(10))
            .unwrap();
    assert!(unknown.observe().await.is_err());
    assert_eq!(unknown.query_count(), 2);
    assert_eq!(unknown.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn cancelled_native_family_stops_followup_and_preserves_original_shutdown_debt() {
    let mut rows = replies();
    rows[4] = Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
    let mut io = FakeRead::new(rows).with_generation(1);
    io.shutdown = SourceShutdown::Unconfirmed;
    let mut source = capture(io, &super::super::shared_tests::subject(), &budget(10)).unwrap();
    assert_eq!(
        CollectionStop::from_error(&source.observe().await.err().unwrap()),
        CollectionStop::CancellationUnconfirmed
    );
    assert_eq!(source.query_count(), 5);
    assert!(source.verify().await.is_err());
    assert_eq!(source.query_count(), 5);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
}
#[test]
fn only_boxed_mssql_instance_can_select_the_cpu_profile_without_default_or_pool_widening() {
    for subject in [
        CollectionSubject::Database,
        CollectionSubject::Shared {
            resource: SharedResourceIdentity {
                engine: culprit_mssql_knowledge::ID,
                kind: SharedResourceKind::Pool,
                namespace: NativeIdentity::new("server"),
                native: NativeIdentity::new("pool"),
            },
        },
    ] {
        assert!(capture(FakeRead::new(vec![]), &subject, &budget(10)).is_err());
    }
    let budget = ProcessCpu.budget(&CollectionBudget::upper_limits());
    assert_eq!(budget.max_queries, 10);
    assert_eq!(budget.max_snapshot_rows, 69);
    assert_eq!(budget.page_bytes, 64 * 1024);
    assert_eq!(budget.total_bytes, 256 * 1024);
    assert_eq!(budget.statement_timeout_ms, 1000);
    assert_eq!(budget.total_timeout_ms, 5000);
}

#[test]
fn concrete_native_cpu_helpers_keep_reader_future_and_output_storage_bounded() {
    fn future_size<Args, Future>(_: impl FnOnce(Args) -> Future) -> usize {
        std::mem::size_of::<Future>()
    }
    let pool =
        future_size(|(reader, owner): (&'static mut crate::read::ReadSession, &'static crate::instance::Context)| {
            culprit_mssql_knowledge::resources::reads::processors::read_cpu_pools(reader, owner, 64)
        });
    let history =
        future_size(|(reader, owner): (&'static mut crate::read::ReadSession, &'static crate::instance::Context)| {
            culprit_mssql_knowledge::resources::reads::processors::read_cpu_history(reader, owner, 1)
        });
    assert!(pool <= 4096, "native pool CPU future {pool}");
    assert!(history <= 4096, "native CPU history future {history}");
    assert!(std::mem::size_of::<Vec<culprit_model::native_counters::NativeCounterSet>>() <= 4096);
}
