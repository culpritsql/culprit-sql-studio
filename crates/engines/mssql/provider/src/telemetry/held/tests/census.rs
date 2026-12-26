mod instance;
use super::{Reader as HeldReader, *};
use crate::resources::test_support::replace;
use crate::value::{Rec, Val};
use culprit_mssql_knowledge::activity::reads::held::fixture::metadata;
use culprit_mssql_knowledge::activity::reads::{
    census_scope::CensusScope,
    held::telemetry::participants::{Census, MAX_BASELINE_READER_QUERIES, MAX_POLL_QUERIES},
};
use culprit_mssql_knowledge::session::scripted::refusal;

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

pub(super) async fn script(
    read: &CaptureRead,
    server: Server,
    shared: bool,
    lacks: &'static [OptionalPart],
    refused: &Arc<RefusedParts>,
) -> Captured {
    let (scope, basis) = if shared {
        (CensusScope::Instance(Box::new(super::instance(server).await.0)), 6)
    } else {
        (CensusScope::Database, 1)
    };
    let session = server.reports(&replace(&metadata(42), &[("scope_basis", Val::Int(basis))]));
    let mut session = server.answering(vec![(&["sys.dm_exec_sessions"], vec![session])]);
    session.lacks = lacks;
    let sources = |frame: &<Census as HeldRequest>::Frame| vec![frame.snapshot.coverage.source.clone()];
    capture_sharing(refused, read, Census { scope, profile: None }, session, sources).await
}

/// Each statement beyond those of a healthy poll replaces one that the server refused before it ran.
#[tokio::test]
async fn a_poll_asks_again_only_without_what_the_server_refused_and_remembers_it() {
    for (id, shared) in [("mssql.activity", false), ("mssql.instance-activity", true)] {
        let read = row(id);
        let servers = if shared { &[Server::Boxed(16)][..] } else { Server::admitted_by(read.sql.admission) };
        for &server in servers {
            let healthy = script(read, server, shared, &[], &Arc::default()).await.statements;
            assert!(healthy.len() <= MAX_BASELINE_READER_QUERIES as usize, "{id} sends {server:?} {}", healthy.len());
            let has_every_part = |sql: &String| OptionalPart::ALL.iter().all(|part| part.taken_out_of(sql) != *sql);
            let at = healthy.iter().position(has_every_part).unwrap();
            for lacks in REFUSED {
                let refused = Arc::default();
                let mut tries = vec![healthy[at].clone()];
                for part in lacks {
                    tries.push(part.taken_out_of(tries.last().unwrap()));
                }
                let mut first = healthy.clone();
                drop(first.splice(at..=at, tries.clone()));
                assert!(first.len() <= MAX_POLL_QUERIES as usize);
                let mut next = healthy.clone();
                next[at] = tries.pop().unwrap();
                for (poll, expected) in [("first", &first), ("next", &next), ("third", &next)] {
                    let sent = script(read, server, shared, lacks, &refused).await.statements;
                    assert_eq!(sent, *expected, "{id}, {server:?} refuses {lacks:?}, {poll} poll");
                }
            }
        }
    }
}

/// One poll of a database on SQL Server, which reports this row.
async fn poll(
    session: &Rec,
    lacks: &'static [OptionalPart],
    refuses: Option<&'static str>,
) -> culprit_model::Result<<Census as HeldRequest>::Frame> {
    let mut io = Server::Boxed(16).answering(vec![(&["sys.dm_exec_sessions"], vec![session.clone()])]);
    (io.lacks, io.refuses) = (lacks, refuses);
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

/// What the views fill is unknown then, and never zero.
#[tokio::test]
async fn a_poll_without_the_transactions_lists_everybody_and_names_the_right_that_it_lacks() {
    let healthy = poll(&session(1), &[], None).await.unwrap().snapshot;
    assert_eq!(healthy.coverage.unread_transactions, None);
    for lacks in [REFUSED[2], REFUSED[3]] {
        let read = poll(&session(1), lacks, None).await.unwrap();
        assert_eq!(read.rows.len(), 1);
        assert!(read.rows[0].session_context.as_ref().unwrap().native.as_ref().unwrap().transaction.is_none());
        assert_eq!(read.rows[0].transaction_age_ms, None);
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
    for lacks in [REFUSED[2], REFUSED[3]] {
        let error = poll(&session(0), lacks, None).await.err().unwrap();
        assert_eq!(error.code, culprit_model::ErrorCode::PermissionDenied);
        assert!(error.message.contains("sees no session but its own"), "{}", error.message);
        assert!(error.message.contains("VIEW SERVER"), "{}", error.message);
    }
}

/// Without the sessions there is no poll, so its answer has to be the refusal and never the limit.
#[tokio::test]
async fn a_server_that_refuses_the_sessions_too_still_says_what_it_refuses() {
    let expected = refusal(culprit_model::ErrorCode::PermissionDenied, 300).into_error();
    for lacks in REFUSED {
        let error = poll(&session(1), lacks, Some("sys.dm_exec_sessions")).await.err().unwrap();
        assert_eq!(error.code, expected.code, "{lacks:?}");
    }
}
