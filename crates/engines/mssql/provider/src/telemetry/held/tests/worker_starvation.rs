use super::*;
use crate::resources::test_support::{FakeRead, replace};
use crate::value::Val;
use culprit_mssql_knowledge::activity::reads::held::fixture::details;
use culprit_mssql_knowledge::activity::reads::held::page_targets::fixture::participant;
use culprit_mssql_knowledge::activity::reads::held::worker_starvation::fixture::{context_from_owner, replies, row};
use culprit_mssql_knowledge::{
    activity::reads::page_server_reads::Availability,
    request_work::workers::{WorkerReadScope, WorkerStarvationRead},
    source_read::SharedResourceReadScope,
};
use culprit_protocol::{CollectionStop, CollectionTarget, LocalResourceReadScope, source_read::SharedReadAuthority};

type WorkerReader<R> = Reader<R, WorkerReadScope>;

fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    bounded("mssql.worker-starvation", requested)
}

fn answering(server: Server) -> ScriptedSession {
    let native = row(server.edition());
    server.answering(vec![
        (&["@targets.nodes("], vec![participant(0, &native)]),
        (&["sys.dm_exec_sql_text("], vec![details(0, "SELECT value FROM dbo.orders WHERE id=42")]),
        (&["sys.dm_os_workers"], vec![server.reports(&native)]),
    ])
}

pub(super) async fn script(read: &CaptureRead, server: Server) -> Vec<Captured> {
    let sources = |read: &WorkerStarvationRead| vec![read.coverage().source];
    let mut captures = Vec::new();
    for shared in [false, true] {
        captures.push(capture(read, scope(server.edition(), shared, true).await, answering(server), sources).await);
    }
    captures
}

fn with_io(
    io: FakeRead,
    expected: WorkerReadScope,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> WorkerReader<FakeRead> {
    let options = ReadOptions { budget: bounded_budget(budget), identity: IdentityDetail::Endpoint };
    WorkerReader::new(ActivityReader::new(io, options, host, port), expected)
}

async fn scope(edition: i64, shared: bool, writable: bool) -> WorkerReadScope {
    let mut context = context_from_owner(edition, shared).await;
    if !shared {
        context.database_writable = Some(writable);
        WorkerReadScope::Local(LocalResourceReadScope::from_context(&context).unwrap())
    } else {
        WorkerReadScope::Shared(SharedResourceReadScope::from_context(&context).unwrap())
    }
}

/// Azure SQL Database and a managed instance report version 12 for good. An installed server that old is refused.
#[tokio::test]
async fn azure_answers_with_version_12_and_an_installed_server_needs_13() {
    for (server, admitted) in [
        (Server::AzureDatabase(Availability::NotApplicable), true),
        (Server::ManagedInstance(12), true),
        (Server::Boxed(13), true),
        (Server::Boxed(12), false),
    ] {
        let owner = owner(server).await;
        assert!(owner.activity.major == 12 || matches!(server, Server::Boxed(13)), "{server:?}");
        let expected = LocalResourceReadScope::from_context(&owner.completed(&owner).unwrap()).unwrap();
        let options = ReadOptions {
            budget: bounded_budget(&CollectionBudget::upper_limits()),
            identity: IdentityDetail::Endpoint,
        };
        let reader = ActivityReader::new(answering(server), options, HOST.into(), PORT);
        let mut source = WorkerReader::new(reader, WorkerReadScope::Local(expected));
        let observed = source.observe().await;
        let asked = source.capture.session().sent.iter().any(|statement| statement.contains("sys.dm_os_workers"));
        assert_eq!(asked, admitted, "{server:?}");
        match observed {
            Ok(read) => assert_eq!(read.point.tasks.len(), 1),
            Err(error) => {
                assert!(!admitted && error.code == culprit_model::ErrorCode::Unsupported, "{server:?}: {error:?}")
            }
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn an_activity_read_that_stops_says_whether_it_had_its_rows() {
    let budget = bounded_budget(&CollectionBudget::upper_limits());
    for (failing, step, page) in [(0, ReadStep::Page, Some(1)), (10, ReadStep::Recheck, None)] {
        let mut native = replies(3);
        native[failing] = Err(crate::read::ReadError::Stopped(CollectionStop::TimedOut));
        let io = FakeRead::new(native).with_generation(1);
        let mut source = with_io(io, scope(3, false, true).await, &budget, "fixture.invalid".into(), 1433);
        assert_eq!(source.observe().await.is_ok(), failing > 0);
        assert!(failing == 0 || source.verify().await.is_err());
        let _ = source.close().await;
        let read = source.stopped_read().unwrap();
        assert_eq!((read.step, read.page), (Some(step), page), "{failing}");
    }
}

#[tokio::test]
async fn one_setup_is_inside_the_total_and_a_tighter_caller_cannot_spend_it_on_final_verification() {
    let budget = bounded_budget(&CollectionBudget::upper_limits());
    assert_eq!(budget.max_queries, 16);
    assert_eq!(ReadSession::budget_after_setup(budget.clone()).unwrap().max_queries, 15);
    for (total, verified) in [(14, true), (13, false)] {
        let mut budget = budget.clone();
        budget.max_queries = total;
        let reader = ReadSession::budget_after_setup(budget.clone()).unwrap().max_queries;
        let io = FakeRead::new(replies(3)).with_generation(1).with_query_limit(reader);
        let expected = scope(3, false, true).await;
        let mut source = with_io(io, expected, &budget, "fixture.invalid".into(), 1433);
        let point = source.observe().await.unwrap().point;
        assert_eq!(source.query_count(), 10);
        assert_eq!(point.tasks.len(), 1);
        assert_eq!(point.requests.len(), 1);
        let verify = source.verify().await;
        if verified {
            assert!(verify.unwrap());
            assert_eq!(source.query_count(), 13);
        } else {
            assert_eq!(CollectionStop::from_error(&verify.unwrap_err()), CollectionStop::QueryLimit);
            assert_eq!(source.query_count(), 12);
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn shared_question_retains_the_native_member_and_readonly_database_execution_remains_distinct() {
    let budget = bounded_budget(&CollectionBudget::upper_limits());
    for shared in [false, true] {
        let expected = scope(3, shared, false).await;
        let mut native = replies(3);
        if !shared {
            for index in [2, 3, 9, 12] {
                for row in native[index].as_mut().unwrap() {
                    *row = replace(row, &[("updateability", Val::Text("READ_ONLY".into()))]);
                }
            }
        }
        let io = FakeRead::new(native).with_generation(1);
        let mut source = with_io(io, expected, &budget, "fixture.invalid".into(), 1433);
        let point = source.observe().await.unwrap().point;
        assert_eq!(matches!(point.context.target, CollectionTarget::Shared(_)), shared);
        assert_eq!(point.context.database_writable, if shared { None } else { Some(false) });
        assert!(source.verify().await.unwrap());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn construction_with_setup_only_refuses_without_native_open_and_bounded_budget_clamps_limits() {
    let mut budget = bounded_budget(&CollectionBudget::upper_limits());
    budget.max_queries = 1;
    let pool = Arc::new(Pool::new(tiberius::Config::new(), None));
    let expected = scope(3, false, true).await;
    let read = super::row("mssql.worker-starvation");
    let Err(error) = open_declared(pool.clone(), read, expected, &budget, HOST.into(), PORT, None) else {
        panic!("setup-only budget must refuse without native open")
    };
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
    assert_eq!(pool.source_shutdown(), SourceShutdown::Quiescent);
    let caller = CollectionBudget {
        max_queries: 12,
        total_timeout_ms: 2000,
        statement_timeout_ms: 300,
        total_bytes: 65536,
        page_bytes: 32768,
        ..Default::default()
    };
    let bounded = bounded_budget(&caller);
    assert_eq!(bounded.max_queries, 12);
    assert_eq!(bounded.total_timeout_ms, 2000);
    assert_eq!(bounded.statement_timeout_ms, 300);
    assert_eq!(bounded.total_bytes, 65536);
    assert_eq!(bounded.page_bytes, 32768);
}

#[tokio::test]
async fn cancelled_native_read_remains_owned_until_close_and_cannot_finish_a_public_answer() {
    let budget = bounded_budget(&CollectionBudget::upper_limits());
    let expected = scope(3, false, true).await;
    let io = FakeRead::new(replies(3)).with_generation(1).pause_on_query(4);
    let mut source = with_io(io, expected, &budget, "fixture.invalid".into(), 1433);
    assert!(tokio::time::timeout(std::time::Duration::from_millis(10), source.observe()).await.is_err());
    assert!(source.verify().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn capped_native_rosters_stay_partial_and_azure_counts_include_the_same_final_owner_check() {
    let mut budget = bounded_budget(&CollectionBudget::upper_limits());
    budget.max_snapshot_rows = 2;
    let mut native = replies(3);
    native[3] = Ok(vec![row(3); 2]);
    let expected = scope(3, false, true).await;
    let mut source =
        with_io(FakeRead::new(native).with_generation(1), expected, &budget, "fixture.invalid".into(), 1433);
    let point = source.observe().await.unwrap().point;
    assert!(point.tasks_limited);
    assert_eq!(point.tasks.len(), 1);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let azure_budget = bounded_budget(&CollectionBudget::upper_limits());
    for shared in [false, true] {
        let expected = scope(5, shared, true).await;
        let mut source = with_io(
            FakeRead::new(replies(5)).with_generation(1),
            expected,
            &azure_budget,
            "fixture.invalid".into(),
            1433,
        );
        source.observe().await.unwrap();
        assert_eq!(source.query_count(), 7);
        assert!(source.verify().await.unwrap());
        assert_eq!(source.query_count(), 8);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
