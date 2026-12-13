use super::*;
use crate::{
    activity::{current_request_work::tests as fixture, readable_secondary_recovery::tests::replies},
    instance::test_support::{epoch, metadata},
    local_source::Context,
    read::ReadSession,
    resources::test_support::FakeRead,
};
use culprit_model::{
    ActivityKey, NativeActivityIdentity,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
};
use culprit_mssql_knowledge::request_work::mssql_request_statement_identity;
use culprit_protocol::{
    CollectionStop, CollectionTarget, LocalResourceReadScope, NativeReadContext,
    request_work::{NativeRequestOrigin, RequestOrigin},
};
use std::sync::atomic::Ordering;

async fn origin_and_scope() -> (NativeRequestOrigin, LocalResourceReadScope) {
    let mut reader = fixture::io(vec![
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![fixture::authority("2020-01-01T06:00:00Z", Some("READ_ONLY"))]),
    ]);
    let owner = Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
    let partition = owner.source_partition().unwrap();
    let target: CollectionTarget = owner.activity.database.into();
    let context = NativeReadContext {
        target: target.clone(),
        partition: partition.clone(),
        database_writable: Some(false),
        observed_from: "2020-01-01T05:59:59Z".into(),
        observed_until: "2020-01-01T05:59:59Z".into(),
    };
    let actor = ActivityKey {
        session: NativeActivityIdentity { id: "42".into(), generation: "2020-01-01T04:00:00.0030000".into() },
        request: Some(NativeActivityIdentity { id: "0".into(), generation: "2020-01-01T05:59:00.0030000".into() }),
        transaction: None,
    };
    let statement_identity = mssql_request_statement_identity("AABB", 0, -1, 7).unwrap();
    let origin = RequestOrigin {
        target: &target,
        partition: &partition,
        database_writable: Some(false),
        observed_at: "2020-01-01T05:59:59Z",
        actor: &actor,
        statement_identity: &statement_identity,
    }
    .into_owned();
    let scope = LocalResourceReadScope::from_context(&context).unwrap();
    (origin, scope)
}

fn with_io<R: NativeRead + 'static>(
    io: R,
    selection: (NativeRequestOrigin, LocalResourceReadScope),
    budget: CollectionBudget,
    host: String,
    port: u16,
) -> Reader<R> {
    let options = ReadOptions { budget: bounded_budget(&budget), identity: IdentityDetail::Endpoint };
    Reader::new(ActivityReader::new(io, options, host, port), RecoveryRequest { selection, profile: None })
}

#[tokio::test]
async fn frozen_redo_reader_observes_and_verifies_the_exact_original_native_context_once() {
    let selection = origin_and_scope().await;
    let io = fixture::io(replies());
    let trace = io.trace.clone();
    let mut source = with_io(io, selection, CollectionBudget::default(), "fixture.invalid".into(), 1433);
    let read = source.observe().await.unwrap();
    assert!(read.context.target.database().unwrap().incarnation.is_none());
    assert_eq!(read.binding, FocusedRequestBinding::Matched);
    assert_eq!(read.membership, FocusedRequestMembership::Observed);
    assert_eq!(read.request_end, BlockingRequestState::SameStatement);
    assert!(read.before.as_ref().is_some_and(|point| point.is_valid() && point.requests.len() == 1));
    assert!(read.after.as_ref().is_some_and(|point| point.is_valid() && point.requests.len() == 1));
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 14, "the existing production owner separately pays SET");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.closes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn strict_caller_fourteen_cannot_skip_final_native_authority_in_the_native_reader() {
    let selection = origin_and_scope().await;
    let mut budget = bounded_budget(&CollectionBudget::default());
    budget.max_queries = 14;
    let reader_limit = ReadSession::budget_after_setup(budget.clone()).unwrap().max_queries;
    assert_eq!(reader_limit, 13);
    let mut io = fixture::io(replies());
    io.inner = FakeRead::new(replies()).with_query_limit(reader_limit);
    let trace = io.trace.clone();
    let mut source = with_io(io, selection, budget, "fixture.invalid".into(), 1433);
    assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), 13);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.closes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn bounded_budget_clamps_recovery_read_limits_and_setup_only_refuses_open() {
    let bounded = bounded_budget(&CollectionBudget::upper_limits());
    assert_eq!(
        (
            bounded.max_queries,
            bounded.max_snapshot_rows,
            bounded.page_rows,
            bounded.statement_timeout_ms,
            bounded.total_timeout_ms,
            bounded.total_bytes,
            bounded.page_bytes,
        ),
        (15, MAX_BLOCKING_PARTICIPANTS, MAX_BLOCKING_PARTICIPANTS, 1000, 5000, 256 * 1024, 64 * 1024)
    );
    let selection = origin_and_scope().await;
    let pool = Arc::new(Pool::new(tiberius::Config::new(), None));
    let budget = CollectionBudget { max_queries: 1, ..Default::default() };
    let Err(error) = open(pool.clone(), selection, &budget, "fixture.invalid".into(), 1433, None) else {
        panic!("setup-only budget must refuse without native open");
    };
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
    assert_eq!(pool.source_shutdown(), SourceShutdown::Quiescent);
}
