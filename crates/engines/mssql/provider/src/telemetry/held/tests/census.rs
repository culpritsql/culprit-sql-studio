mod instance;
use super::{Reader as HeldReader, *};
use crate::resources::test_support::replace;
use crate::value::{Rec, Val};
use culprit_model::ActivityScopeBasis;
use culprit_mssql_knowledge::activity::reads::held::fixture::{census_row, metadata};
use culprit_mssql_knowledge::activity::reads::{
    census_scope::CensusScope,
    held::telemetry::participants::{Census, MAX_POLL_QUERIES},
    query_memory,
};
use culprit_mssql_knowledge::session::scripted::refusal;

type CensusReader<R> = HeldReader<R, Census>;

fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    bounded("mssql.activity", requested)
}

/// What a poll may take if nobody configured a budget.
fn standard_budget() -> CollectionBudget {
    bounded_budget(&culprit_protocol::TelemetryCollection::<()>::Activity.standard_budget())
}

#[test]
fn baseline_budget_is_shared_by_native_and_frozen_owners_without_loosening_tighter_limits() {
    let bounded = standard_budget();
    assert_eq!(bounded.max_queries, MAX_POLL_QUERIES + crate::read::ReadSession::SESSION_SETUP_QUERIES);
    assert_eq!(bounded.max_snapshot_rows, culprit_protocol::activity::MOST_SESSIONS);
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

/// What a whole capture sends within the budget that the row allows.
async fn sent(read: &CaptureRead, server: Server, shared: bool, hides_transactions: bool) -> Vec<String> {
    let (scope, basis) = if shared {
        (CensusScope::Instance(Box::new(super::instance(server).await.0)), 6)
    } else {
        (CensusScope::Database, 1)
    };
    let session = replace(&metadata(42), &[("scope_basis", Val::Int(basis))]);
    let nobody = query_memory::fixture::answer("");
    let mut session = server.answering(vec![
        (&["sys.dm_exec_sessions"], vec![server.reports(&session)]),
        (&["sys.dm_exec_query_memory_grants"], vec![nobody]),
    ]);
    session.hides_transactions = hides_transactions;
    let budget = crate::capture_budgets::after_setup(budget(read)).unwrap();
    session.query_limit = budget.max_queries;
    let options = ReadOptions { budget, identity: IdentityDetail::Endpoint };
    let reader = ActivityReader::new(session, options, HOST.into(), PORT);
    let mut capture = HeldCapture::new(reader, Census { scope, profile: None });
    let frame = capture.observe().await.unwrap();
    assert!(capture.verify().await.unwrap());
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    assert_eq!(read.sources, [frame.snapshot.coverage.source.as_str()]);
    capture.session().sent.clone()
}

/// A login without the right loses the transactions and nothing else, so the poll doesn't ask again.
#[tokio::test]
async fn a_poll_sends_the_same_statements_whatever_the_server_refuses() {
    for (id, shared) in [("mssql.activity", false), ("mssql.instance-activity", true)] {
        let read = row(id);
        let servers = if shared { &[Server::Boxed(16)][..] } else { Server::admitted_by(read.sql.admission) };
        for &server in servers {
            let healthy = sent(read, server, shared, false).await;
            assert!(healthy.len() <= MAX_POLL_QUERIES as usize, "{id} sends {server:?} {}", healthy.len());
            let refused = sent(read, server, shared, true).await;
            assert_eq!(refused, healthy, "{id}, {server:?}");
        }
    }
}

/// One poll of a database on SQL Server, which reports this row.
async fn poll(
    session: &Rec,
    hides_transactions: bool,
    refuses: Option<&'static str>,
) -> culprit_model::Result<<Census as HeldRequest>::Frame> {
    let mut io = Server::Boxed(16).answering(vec![(&["sys.dm_exec_sessions"], vec![session.clone()])]);
    (io.hides_transactions, io.refuses) = (hides_transactions, refuses);
    let budget = crate::capture_budgets::after_setup(budget(row("mssql.activity"))).unwrap();
    io.query_limit = budget.max_queries;
    let options = ReadOptions { budget, identity: IdentityDetail::Endpoint };
    let reader = ActivityReader::new(io, options, HOST.into(), PORT);
    let mut poll = HeldCapture::new(reader, Census { scope: CensusScope::Database, profile: None });
    let frame = poll.observe().await;
    assert_eq!(poll.close().await, SourceShutdown::Quiescent);
    frame
}

fn session(database_wide: i64) -> Rec {
    let values = [("scope_basis", Val::Int(1)), ("database_wide", Val::Int(database_wide))];
    Server::Boxed(16).reports(&replace(&metadata(42), &values))
}

/// A session with a transaction of this database, while it runs a request and while it is idle.
fn in_transaction() -> [Rec; 2] {
    let since = Val::Text("2020-01-01T07:58:30".into());
    let open = [
        ("scope_basis", Val::Int(2)),
        ("open_transaction_count", Val::Int(1)),
        ("transaction_id", Val::Int(123)),
        ("transaction_start", since),
        ("transaction_opened_by_user", Val::Bool(true)),
    ];
    let idle = replace(&census_row(42, None, "sleeping"), &open);
    [census_row(42, Some(0), "running"), idle].map(|row| Server::Boxed(16).reports(&row))
}

/// What the views fill is unknown then, and never zero. Everything else about a session stays: since when it is there, its
/// state, its client, what it runs and waits for, and that it has a transaction open.
#[tokio::test]
async fn a_poll_without_the_transactions_lists_everybody_and_names_the_right_that_it_lacks() {
    for session in in_transaction() {
        let healthy = poll(&session, false, None).await.unwrap();
        assert_eq!(healthy.snapshot.coverage.unread_transactions, None);
        let mut known = healthy.rows;
        let [one] = known.as_mut_slice() else { panic!("{known:?}") };
        let native = one.session_context.as_mut().unwrap().native.as_mut().unwrap();
        assert!(native.transaction.take().is_some() && one.transaction_age_ms.take().is_some());
        // Nobody knows then that an idle session is here because of its transaction.
        assert_eq!(one.key.transaction.take().is_some(), one.idle);
        if one.idle {
            one.scope = ActivityScopeBasis::SessionDatabase;
        }
        assert_eq!(one.open_transactions, Some(1));
        let read = poll(&session, true, None).await.unwrap();
        assert_eq!(read.rows, known, "only the transaction is missing");
        let coverage = &read.snapshot.coverage;
        assert!(coverage.is_valid() && coverage.fully_observed(), "nobody is missing");
        assert_eq!(read.snapshot.counted.idle_in_transaction, None);
        let said = coverage.missing_rows_message().unwrap().render();
        assert!(said.contains("which transactions") && said.contains("VIEW SERVER STATE"), "{said}");
    }
}

/// Outside Azure SQL Database, a login without the right sees its own session alone. A poll that lists only that one looks
/// as if nobody waited.
#[tokio::test]
async fn a_login_that_sees_only_itself_gets_an_error_with_the_right_and_no_empty_poll() {
    let error = poll(&session(0), true, None).await.err().unwrap();
    assert_eq!(error.code, culprit_model::ErrorCode::PermissionDenied);
    assert!(error.message.contains("sees no session but its own"), "{}", error.message);
    assert!(error.message.contains("VIEW SERVER"), "{}", error.message);
}

/// Without the sessions there is no poll, so its answer has to be the refusal and never the limit.
#[tokio::test]
async fn a_server_that_refuses_the_sessions_too_still_says_what_it_refuses() {
    let expected = refusal(culprit_model::ErrorCode::PermissionDenied, 300).into_error();
    let error = poll(&session(1), true, Some("sys.dm_exec_sessions")).await.err().unwrap();
    assert_eq!(error.code, expected.code);
}
