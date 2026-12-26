mod instance;
use super::{Reader as HeldReader, *};
use crate::resources::test_support::replace;
use crate::value::Val;
use culprit_mssql_knowledge::activity::MEMORY_HINT;
use culprit_mssql_knowledge::activity::reads::held::fixture::metadata;
use culprit_mssql_knowledge::activity::reads::{
    census_scope::CensusScope,
    held::telemetry::participants::{Census, MAX_BASELINE_READER_QUERIES, MAX_POLL_QUERIES},
};

type CensusReader<R> = HeldReader<R, Census>;

fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    bounded("mssql.activity", requested)
}

#[test]
fn baseline_budget_is_shared_by_native_and_frozen_owners_without_loosening_tighter_limits() {
    let bounded = bounded_budget(&CollectionBudget::default());
    assert_eq!(bounded.max_queries, MAX_POLL_QUERIES + crate::read::ReadSession::SESSION_SETUP_QUERIES);
    assert_eq!(bounded.max_snapshot_rows, 500);
    assert_eq!(bounded.page_rows, 500.min(CollectionBudget::default().page_rows));
    assert_eq!(bounded.statement_timeout_ms, 1_000);
    assert_eq!(bounded.total_timeout_ms, 15_000);
    bounded.validate().unwrap();
    let strict = CollectionBudget {
        max_queries: 2,
        max_snapshot_rows: 3,
        page_rows: 1,
        statement_timeout_ms: 500,
        total_timeout_ms: 1_000,
        ..CollectionBudget::default()
    };
    assert_eq!(bounded_budget(&strict), strict);
}

pub(super) async fn script(read: &CaptureRead, server: Server, shared: bool, lacks_memory_hint: bool) -> Captured {
    let (scope, basis) = if shared {
        (CensusScope::Instance(Box::new(super::instance(server).await.0)), 6)
    } else {
        (CensusScope::Database, 1)
    };
    let session = server.reports(&replace(&metadata(42), &[("scope_basis", Val::Int(basis))]));
    let mut session = server.answering(vec![(&["sys.dm_exec_sessions"], vec![session])]);
    session.lacks_memory_hint = lacks_memory_hint;
    let sources = |frame: &<Census as HeldRequest>::Frame| vec![frame.snapshot.coverage.source.clone()];
    capture(read, Census { scope, profile: None }, session, sources).await
}

#[tokio::test]
async fn only_a_server_that_refuses_the_memory_hint_gets_one_more_statement_of_a_poll() {
    for (id, shared) in [("mssql.activity", false), ("mssql.instance-activity", true)] {
        let read = row(id);
        let servers = if shared { &[Server::Boxed(16)][..] } else { Server::admitted_by(read.sql.admission) };
        for &server in servers {
            let taken = script(read, server, shared, false).await.statements;
            assert!(taken.len() <= MAX_BASELINE_READER_QUERIES as usize, "{id} sends {server:?} {}", taken.len());
            let refused = script(read, server, shared, true).await.statements;
            let at = taken.iter().position(|statement| statement.contains(MEMORY_HINT)).unwrap();
            let mut expected = taken.clone();
            expected.insert(at + 1, taken[at].replace(MEMORY_HINT, ""));
            assert_eq!(refused, expected, "{id} on {server:?}");
        }
    }
}

/// Without these views there is no poll, so its answer has to be the refusal and never the limit.
#[tokio::test]
async fn a_server_that_refuses_the_memory_hint_and_the_transactions_still_says_what_it_refuses() {
    for lacks_memory_hint in [false, true] {
        let mut session = Server::Boxed(16).answering(vec![]);
        session.lacks_memory_hint = lacks_memory_hint;
        session.refuses = Some("sys.dm_tran_session_transactions");
        let budget = crate::capture_budgets::after_setup(budget(row("mssql.activity"))).unwrap();
        session.query_limit = budget.max_queries;
        let options = ReadOptions { budget, identity: IdentityDetail::Endpoint };
        let reader = ActivityReader::new(session, options, HOST.into(), PORT);
        let mut poll = HeldCapture::new(reader, Census { scope: CensusScope::Database, profile: None });
        let error = poll.observe().await.err().unwrap();
        assert_eq!(error.code, culprit_model::ErrorCode::PermissionDenied);
        assert_eq!(poll.close().await, SourceShutdown::Quiescent);
    }
}
