use super::{Reader as HeldReader, *};
use crate::instance::test_support::{epoch, metadata};
use crate::local_source::Context;
use crate::read::ReadSession;
use crate::resources::test_support::FakeRead;
use crate::value::Val;
use culprit_model::identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership};
use culprit_mssql_knowledge::activity::reads::held::readable_secondary_recovery_fixture::{ag, redo_row, replies};
use culprit_mssql_knowledge::activity::reads::held::telemetry::recovery::RecoveryRequest;
use culprit_protocol::{
    CollectionStop, LocalResourceReadScope, MAX_BLOCKING_PARTICIPANTS, request_work::NativeRequestOrigin,
};
use std::sync::atomic::Ordering;

type Reader<R> = HeldReader<R, RecoveryRequest>;

fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    bounded("mssql.readable-secondary-recovery", requested)
}

async fn origin_and_scope() -> (NativeRequestOrigin, LocalResourceReadScope) {
    let mut reader = culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::io(vec![
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::authority(
            "2020-01-01T06:00:00Z",
            Some("READ_ONLY"),
        )]),
    ]);
    let owner = Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
    selection_on(&owner)
}

/// The request that reads on the secondary, and the database that it reads.
fn selection_on(owner: &Context) -> (NativeRequestOrigin, LocalResourceReadScope) {
    let scope = LocalResourceReadScope::from_context(&owner.completed(owner).unwrap()).unwrap();
    (culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::origin_on(owner, None), scope)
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
    let io = culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::io(replies());
    let trace = io.trace.clone();
    let mut source = with_io(io, selection, CollectionBudget::default(), "fixture.invalid".into(), 1433);
    let read = source.observe().await.unwrap().read;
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
    let mut io = culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::io(replies());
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
    let request = RecoveryRequest { selection, profile: None };
    let read = row("mssql.readable-secondary-recovery");
    let Err(error) = open_declared(pool.clone(), read, request, &budget, "fixture.invalid".into(), 1433, None) else {
        panic!("setup-only budget must refuse without native open");
    };
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
    assert_eq!(pool.source_shutdown(), SourceShutdown::Quiescent);
}

pub(super) async fn script(read: &CaptureRead) -> Captured {
    const AT: &str = "2020-01-01T06:00:00Z";
    // The row admits an endpoint, and the read itself only a secondary.
    let server = Server::ReadableSecondary(16);
    let selection = selection_on(&owner(server).await);
    let session = server.answering(vec![
        (&["hadr_enabled"], vec![culprit_mssql_knowledge::replication::reads::fixture::layout(Val::Int(1), 1)]),
        (&["recovery_observed_at"], vec![ag(AT)]),
        (&["redo_session_id"], vec![redo_row(AT)]),
        (
            &["@targets xml"],
            vec![
                server
                    .reports(&culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::point(AT)),
            ],
        ),
    ]);
    // The frame names no source. The capture that is made of it does.
    let source = culprit_protocol::READABLE_SECONDARY_RECOVERY_SOURCE;
    capture(read, RecoveryRequest { selection, profile: None }, session, |_| vec![source.into()]).await
}
