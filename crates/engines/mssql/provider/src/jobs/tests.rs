use super::*;
use crate::read::SqlServerSession;
use crate::read::{FrozenReader, ReadSession};
use crate::resources::test_support::FakeRead;
use culprit_model::{NativeIdentity, SharedResourceIdentity, SourceState};
use culprit_mssql_knowledge::agent_jobs::reads::MAX_SOURCE_QUERIES;
use culprit_mssql_knowledge::agent_jobs::reads::fixture::{MSSQL_AGENT_HISTORY_SOURCE, replies};
use culprit_mssql_knowledge::agent_jobs::reads::inventory::AgentJobsRequest;
use culprit_mssql_knowledge::query_store::reads::history::fixture::opening;
use culprit_mssql_knowledge::session::FrozenRequest;
use culprit_protocol::CollectionTarget;
use culprit_protocol::{CollectionBudget, CollectionSubject};
use culprit_read::NativeFrozenCapture;

fn request() -> (CollectionSubject, CollectionBudget) {
    (
        CollectionSubject::Shared {
            resource: SharedResourceIdentity {
                engine: culprit_mssql_knowledge::ID,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("fixture-machine").qualified("kind", "sql-server-network-machine"),
                native: NativeIdentity::new("fixture-machine\\NATIVE").qualified("kind", "sql-server-instance"),
            },
        },
        bounded_budget(&CollectionBudget::upper_limits()),
    )
}

#[tokio::test]
async fn scan_and_snapshot_share_one_bounded_native_reader_with_independent_instance_and_agent_context() {
    let mut io = FakeRead::new(replies());
    let budget = bounded_budget(&CollectionBudget::upper_limits());
    let (captured, coverage) = collect_from(&mut io, &budget, "fixture.invalid", 1433).await;
    let captured = captured.unwrap();
    assert_eq!(io.queries(), 13);
    assert_eq!(io.closed, 1);
    assert!(matches!(captured.context.target, CollectionTarget::Shared(_)));
    assert_eq!(captured.context.database_writable, None);
    assert_eq!(coverage.outcomes().len(), 4);
    assert_eq!(
        captured.sources.iter().find(|source| source.source == MSSQL_AGENT_HISTORY_SOURCE).unwrap().state,
        SourceState::Partial
    );
    assert!(io.calls.iter().all(|call| call.sql.contains("/* culprit */")));
    assert!(io.calls.iter().all(|call| !call.sql.contains(".command")
        && !call.sql.contains(".message")
        && !call.sql.contains("owner_sid")
        && !call.sql.contains("sp_start_job")));
    let (subject, budget) = request();
    let capture = AgentJobsRequest.capture(opening(subject.clone(), budget)).unwrap();
    let mut reader = FrozenReader::bind(FakeRead::new(replies()), capture);
    let observed = reader.observe().await.unwrap();
    assert_eq!(reader.query_count(), 13);
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.query_count(), 13, "finish does not issue a rescue query");
    assert_eq!(observed.observations.len(), captured.observations.len());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(reader.session().closed, 1);
}
#[tokio::test]
async fn collection_setup_keeps_all_thirteen_native_checks_and_refuses_the_stricter_original_caller() {
    for maximum in [MAX_SOURCE_QUERIES, MAX_SOURCE_QUERIES + ReadSession::SESSION_SETUP_QUERIES] {
        let caller = CollectionBudget { max_queries: maximum, ..CollectionBudget::upper_limits() };
        let total = crate::capture_budgets::bounded("mssql.agent-jobs", &caller);
        assert_eq!(total.max_queries, maximum);
        let native = ReadSession::budget_after_setup(total.clone()).unwrap();
        let (subject, _) = request();
        let capture = AgentJobsRequest.capture(opening(subject.clone(), total)).unwrap();
        let mut reader = FrozenReader::bind(FakeRead::new(replies()).with_query_limit(native.max_queries), capture);
        let result = reader.observe().await;
        if maximum == MAX_SOURCE_QUERIES {
            assert_eq!(
                CollectionStop::from_error(&result.expect_err("the stricter caller cannot fund the final check")),
                CollectionStop::QueryLimit
            );
            assert_eq!(reader.query_count(), MAX_SOURCE_QUERIES - ReadSession::SESSION_SETUP_QUERIES);
            assert!(!reader.verify().await.unwrap(), "the final native epoch check cannot be skipped");
        } else {
            result.unwrap();
            assert!(reader.verify().await.unwrap());
            assert_eq!(reader.query_count(), MAX_SOURCE_QUERIES);
        }
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert_eq!(reader.session().closed, 1);
    }
}

#[tokio::test]
async fn failed_agent_retry_retires_the_prior_observations_epoch() {
    let (subject, budget) = request();
    let declaration = AgentJobsRequest.capture(opening(subject.clone(), budget)).unwrap();
    let io = FakeRead::new(replies()).with_query_limit(MAX_SOURCE_QUERIES);
    let mut reader = FrozenReader::bind(io, declaration);
    assert!(!reader.verify().await.unwrap());
    reader.observe().await.unwrap();
    assert!(reader.verify().await.unwrap());
    let error = reader.observe().await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
    assert!(!reader.verify().await.unwrap());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(reader.session().closed, 1);
}
