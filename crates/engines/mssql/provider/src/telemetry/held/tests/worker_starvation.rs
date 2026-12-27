use super::*;
use crate::resources::test_support::{FakeRead, replace};
use crate::value::{Rec, Val};
use culprit_mssql_knowledge::activity::reads::held::fixture::details;
use culprit_mssql_knowledge::activity::reads::held::worker_starvation::fixture::{
    CHECKED_BEFORE, SERVER, TASKS, TEXTS, batch, context_from_owner, replies, row,
};
use culprit_mssql_knowledge::{
    activity::reads::page_server_reads::Availability,
    request_work::workers::{WorkerReadScope, WorkerStarvationRead},
};
use culprit_protocol::{CollectionStop, CollectionTarget, LocalResourceReadScope, SharedResourceReadScope};

type WorkerReader<R> = Reader<R, WorkerReadScope>;

fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    bounded("mssql.worker-starvation", requested)
}

fn answering(server: Server, task: &Rec) -> ScriptedSession {
    let results = batch(&server.reports(task)).to_vec();
    let texts = vec![details(0, "SELECT value FROM dbo.orders WHERE id=42")];
    server
        .answering(vec![server.load(), (&["sys.dm_exec_sql_text("], texts)])
        .with_batch("sys.dm_os_workers", results)
        .with_final_proof(culprit_mssql_knowledge::local_source::Detail::Activity)
}

pub(super) async fn script(read: &CaptureRead, server: Server) -> Vec<Captured> {
    let sources = |read: &WorkerStarvationRead| vec![read.coverage().source];
    let mut captures = Vec::new();
    let client = row(server.edition());
    let module = replace(&client, &[("sql_handle", super::server::procedure())]);
    for shared in [false, true] {
        for task in [&client, &module] {
            captures.push(
                capture(read, scope(server.edition(), shared, true).await, answering(server, task), sources).await,
            );
        }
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
        let reader = ActivityReader::new(answering(server, &row(server.edition())), options, HOST.into(), PORT);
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

/// Without a free worker, the time of the read can be over before each of its questions. Nobody gets an answer before the
/// batch is there, and after it only the texts can be missing.
#[tokio::test]
async fn a_read_whose_time_is_over_keeps_what_the_batch_said() {
    let budget = bounded_budget(&CollectionBudget::upper_limits());
    for (failing, answered) in [(0, false), (CHECKED_BEFORE, false), (TEXTS, true)] {
        let mut native = replies(3);
        native[failing] = Err(crate::read::ReadError::Stopped(CollectionStop::TimedOut));
        let io = FakeRead::new(native).with_generation(1);
        let mut source = with_io(io, scope(3, false, true).await, &budget, "fixture.invalid".into(), 1433);
        let read = source.observe().await;
        assert_eq!(read.is_ok(), answered, "{failing}");
        if let Ok(read) = read {
            assert_eq!((read.point.tasks.len(), read.point.requests.len()), (1, 1));
            assert!(!read.point.requests[0].observation.statement.is_available());
            assert!(source.verify().await.unwrap(), "that asks for nothing more");
        }
        let _ = source.close().await;
        let stopped = source.stopped_read().unwrap();
        assert!(answered || (stopped.step, stopped.page) == (Some(ReadStep::Page), Some(1)), "{failing}");
    }
}

#[tokio::test]
async fn one_setup_is_inside_the_total_and_the_answer_needs_no_final_verification() {
    let budget = bounded_budget(&CollectionBudget::upper_limits());
    assert_eq!(budget.max_queries, 9);
    assert_eq!(ReadSession::budget_after_setup(budget.clone()).unwrap().max_queries, 8);
    // Both source proofs and the load check fit in seven including setup. One more dispatch also gets the SQL.
    for (total, answered) in [(8, true), (7, true), (6, false)] {
        let mut budget = budget.clone();
        budget.max_queries = total;
        let reader = ReadSession::budget_after_setup(budget.clone()).unwrap().max_queries;
        let io = FakeRead::new(replies(3)).with_generation(1).with_query_limit(reader);
        let expected = scope(3, false, true).await;
        let mut source = with_io(io, expected, &budget, "fixture.invalid".into(), 1433);
        match source.observe().await {
            Ok(read) => {
                assert!(answered && source.verify().await.unwrap());
                assert_eq!(source.query_count(), total - 1);
                assert_eq!((read.point.tasks.len(), read.point.requests.len()), (1, 1));
                assert_eq!(read.point.requests[0].observation.statement.is_available(), total == 8);
            }
            Err(error) => {
                assert!(!answered);
                assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
                assert_eq!(source.query_count(), total - 1);
            }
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
            for index in [2, TASKS, SERVER] {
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
        max_queries: 5,
        total_timeout_ms: 2000,
        statement_timeout_ms: 300,
        total_bytes: 65536,
        page_bytes: 32768,
        ..Default::default()
    };
    let bounded = bounded_budget(&caller);
    assert_eq!(bounded.max_queries, 5);
    assert_eq!(bounded.total_timeout_ms, 2000);
    assert_eq!(bounded.statement_timeout_ms, 300);
    assert_eq!(bounded.total_bytes, 65536);
    assert_eq!(bounded.page_bytes, 32768);
}

#[tokio::test]
async fn cancelled_native_read_remains_owned_until_close_and_cannot_finish_a_public_answer() {
    let budget = bounded_budget(&CollectionBudget::upper_limits());
    let expected = scope(3, false, true).await;
    let io = FakeRead::new(replies(3)).with_generation(1).pause_on_query(2);
    let mut source = with_io(io, expected, &budget, "fixture.invalid".into(), 1433);
    assert!(tokio::time::timeout(std::time::Duration::from_millis(10), source.observe()).await.is_err());
    assert!(!source.verify().await.unwrap(), "cancellation cannot leave a publishable proof");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn capped_native_rosters_stay_partial_and_azure_asks_once_more_which_server_it_is() {
    let mut budget = bounded_budget(&CollectionBudget::upper_limits());
    budget.max_snapshot_rows = 2;
    let mut native = replies(3);
    native[TASKS] = Ok(vec![row(3); 2]);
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
        assert_eq!(source.query_count(), 6);
        assert!(source.verify().await.unwrap());
        assert_eq!(source.query_count(), 6);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
