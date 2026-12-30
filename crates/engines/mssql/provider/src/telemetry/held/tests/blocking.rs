use super::{Reader as HeldReader, *};
use crate::activity::blocking::tests::unconfirmed_reader;
use crate::read::ReadSession;
use crate::resources::test_support::replace;
use crate::value::{Rec, Val};
use culprit_mssql_knowledge::activity::reads::held::blocking::fixture::{
    asked, bound, locked_object, owner, reader, replies, waiter,
};
use culprit_mssql_knowledge::activity::reads::held::blocking::{ChainEnd, RecordedWork, WantedName};
use culprit_mssql_knowledge::activity::reads::held::fixture::{details, procedure};
use culprit_mssql_knowledge::activity::reads::held::page_targets::fixture::participant;
use culprit_mssql_knowledge::activity::reads::roster::fixture::position;
use culprit_mssql_knowledge::{
    activity::{
        blocking::{BlockingLookup, BlockingRead},
        reads::held::telemetry::{blocking_statements::StatementRequest, participants::BlockingRequest},
    },
    session::SqlServerSession,
};
use culprit_protocol::{CollectionStop, NativeReadContext, activity::ActivityWaitOwner, request_work::RequestOrigin};
mod azure;

type BlockingReader<R> = HeldReader<R, BlockingRequest>;

fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    bounded("mssql.blocking", requested)
}

async fn lookup_and_context() -> (BlockingLookup, NativeReadContext) {
    let mut values = bound();
    values.push(Ok(vec![waiter(), owner()]));
    values.extend(bound());
    from_census(values).await
}

async fn from_census(values: Vec<crate::read::ReadResult<Vec<Rec>>>) -> (BlockingLookup, NativeReadContext) {
    seen_by(reader(values, CollectionBudget::default())).await
}

/// The request that waits in a census of this server, and what it waits for.
async fn seen_by<R: SqlServerSession>(mut original: ActivityReader<R>) -> (BlockingLookup, NativeReadContext) {
    let frame = crate::activity::census::capture(&mut original, None).await.unwrap();
    assert_eq!(original.close().await, SourceShutdown::Quiescent);
    let current = frame.rows.iter().find(|row| row.key.session.id == "42").unwrap();
    let owners = current.wait.iter().flat_map(|wait| &wait.owners).filter_map(ActivityWaitOwner::session).collect();
    let origin = RequestOrigin {
        target: &frame.context.target,
        partition: &frame.context.partition,
        database_writable: frame.snapshot.database_writable,
        observed_at: &frame.snapshot.at,
        actor: &current.key,
        statement_identity: current.statement_identity.as_ref(),
        code: current.code.as_ref().map(|code| &code.identity),
    }
    .into_owned();
    let lookup = BlockingLookup {
        recorded: Vec::new(),
        ends: Vec::new(),
        locks: Vec::new(),
        origin,
        epoch: frame.snapshot.epoch.clone().unwrap(),
        query_hash: current.query_hash.clone(),
        owner_sessions: owners,
        waits_for_lock: true,
    };
    (lookup, frame.context)
}

#[test]
fn the_follow_up_may_send_every_query_that_a_chain_can_need_and_keeps_every_tighter_limit() {
    let budget = bounded_budget(&CollectionBudget::default());
    assert_eq!(budget.max_queries, 18);
    let poll = bounded("mssql.activity", &CollectionBudget::default()).max_queries;
    assert_eq!(poll, 10, "the last one asks for the queues for query memory, and no follow-up about a lock does");
    assert_eq!(ReadSession::budget_after_setup(budget.clone()).unwrap().max_queries, 17);
    assert_eq!(budget.statement_timeout_ms, 1_000);
    assert_eq!(budget.total_timeout_ms, 15_000);
    assert_eq!(budget.max_snapshot_rows, 500);
    let strict = CollectionBudget {
        max_queries: 4,
        max_snapshot_rows: 3,
        page_rows: 1,
        statement_timeout_ms: 200,
        total_timeout_ms: 400,
        ..Default::default()
    };
    assert_eq!(bounded_budget(&strict), strict);
}

#[tokio::test]
async fn a_tighter_total_caller_allowance_cannot_skip_the_last_native_authority_guard() {
    let (lookup, _) = lookup_and_context().await;
    let values = replies(vec![waiter(), owner()], true, true);
    let budget = bounded_budget(&CollectionBudget { max_queries: 9, ..Default::default() });
    let reader_budget = ReadSession::budget_after_setup(budget.clone()).unwrap();
    let io = crate::resources::test_support::FakeRead::new(values).with_query_limit(reader_budget.max_queries);
    let mut current = ActivityReader::new(
        io,
        ReadOptions { budget, identity: IdentityDetail::Endpoint },
        "fixture.invalid".into(),
        1433,
    );
    let error = current.capture_focused_blocking_with_profile(&lookup, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
    assert_eq!(current.query_count(), 8);
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn the_real_blocking_reader_observes_once_and_reuses_its_completed_native_final_bound() {
    let (lookup, _) = lookup_and_context().await;
    let budget = bounded_budget(&CollectionBudget { page_rows: 1, ..Default::default() });
    let mut capture = BlockingReader::new(
        reader(replies(vec![waiter(), owner()], true, true), budget),
        BlockingRequest { lookup, profile: None },
    );
    assert_eq!(capture.query_count(), 0);
    let read = capture.observe().await.unwrap();
    let captured_queries = capture.query_count();
    assert_eq!(captured_queries, 11);
    assert_eq!(read.frame.rows.len(), 2);
    assert!(capture.verify().await.unwrap());
    assert_eq!(capture.query_count(), captured_queries, "verification cannot start a second native read");
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn focused_safety_profile_checks_the_selected_source_and_the_original_connection_generation() {
    use crate::resources::test_support::FakeRead;
    let (lookup, context) = lookup_and_context().await;
    let budget = bounded_budget(&CollectionBudget::upper_limits());
    for change_connection in [false, true] {
        let guard = crate::telemetry::scripted_profile::builtin(
            context.target.clone(),
            context.partition.clone(),
            context.database_writable,
            || true,
        );
        let io = FakeRead::new(replies(vec![waiter(), owner()], true, true)).with_generation(1);
        let io = if change_connection { io.change_generation_at(6) } else { io };
        let reader = ActivityReader::new(
            io,
            ReadOptions { budget: budget.clone(), identity: IdentityDetail::Endpoint },
            "fixture.invalid".into(),
            1433,
        );
        let mut capture = BlockingReader::new(
            reader,
            BlockingRequest {
                lookup: BlockingLookup {
                    recorded: Vec::new(),
                    ends: Vec::new(),
                    locks: Vec::new(),
                    origin: lookup.origin.clone(),
                    epoch: lookup.epoch.clone(),
                    query_hash: lookup.query_hash.clone(),
                    owner_sessions: lookup.owner_sessions.clone(),
                    waits_for_lock: true,
                },
                profile: Some(guard.binding()),
            },
        );
        let result = capture.observe().await;
        if change_connection {
            assert_eq!(CollectionStop::from_error(&result.err().unwrap()), CollectionStop::SourceChanged);
        } else {
            let read = result.unwrap();
            assert_eq!(read.frame.rows.len(), 2);
            assert!(capture.verify().await.unwrap());
            assert_eq!(capture.query_count(), 11);
        }
        assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn incomplete_final_native_proof_and_unconfirmed_shutdown_never_publish_a_verified_capture() {
    let (lookup, _) = lookup_and_context().await;
    let budget = bounded_budget(&CollectionBudget::default());
    let mut values = replies(vec![waiter(), owner()], true, true);
    values[9] = Err(crate::read::ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
    let mut capture =
        BlockingReader::new(unconfirmed_reader(values, budget), BlockingRequest { lookup, profile: None });
    assert_eq!(
        CollectionStop::from_error(&capture.observe().await.err().unwrap()),
        CollectionStop::CancellationUnconfirmed
    );
    assert!(capture.verify().await.is_err());
    assert_eq!(capture.close().await, SourceShutdown::Unconfirmed);
}

/// The second participant runs a module. Its two endpoint checks must name the same handle.
fn locks() -> Vec<Rec> {
    use culprit_mssql_knowledge::activity::reads::held::blocking::metadata_locks::fixture::{endpoint, entries};
    let mut list = endpoint(entries());
    list[2] = replace(&list[2], &[("checked_sql_handle", procedure())]);
    list
}

/// A request waits for a schema lock whose owner waits too, which is when the locks themselves are read.
fn sessions() -> Vec<Rec> {
    let mut sessions = culprit_mssql_knowledge::activity::reads::held::blocking::metadata_locks::fixture::actors();
    let waits_for = Val::Text("OBJECT: 7:245575913:0 ".into());
    sessions[1] = replace(&sessions[1], &[("sql_handle", procedure()), ("wait_resource", waits_for)]);
    sessions
}

pub(super) fn answers(server: Server) -> Vec<Answer> {
    use culprit_mssql_knowledge::request_work::lock_proof::recorded::{recorded, row};
    let member = [("replica_id", Val::Text("91487244-730d-4b83-8e49-d482241c7288".into()))];
    let sessions = sessions().iter().map(|row| server.reports(&replace(row, &member))).collect::<Vec<_>>();
    // The lock belongs to the transaction in which the poll saw the idle session.
    let mut taken = recorded("8v");
    taken["locks"][0]["owner_id"] = "1066".into();
    vec![
        server.load(),
        (&["has_service_broker"], vec![row(0, &taken)]),
        (&["@name table("], vec![locked_object(0, "dbo.close_day", None, "P")]),
        (&["@locks table"], locks()),
        (&["sys.dm_exec_sql_text("], vec![details(1, "SELECT id FROM dbo.orders")]),
        (&["sys.dm_exec_sessions", "@targets xml"], vec![participant(position(&sessions, "42"), &sessions[0])]),
        (&["sys.dm_exec_sessions"], sessions),
    ]
}

/// The question about the request that waits there.
pub(super) async fn question(server: Server) -> BlockingRequest {
    let options = ReadOptions { budget: CollectionBudget::default(), identity: IdentityDetail::Endpoint };
    let census = ActivityReader::new(server.answering(answers(server)), options, HOST.into(), PORT);
    // The collector always asks about everybody that the poll saw in the chain.
    let chain = asked(sessions()).await;
    let lookup = BlockingLookup {
        recorded: chain.iter().filter_map(RecordedWork::of).collect(),
        ends: ChainEnd::all_in(&chain),
        locks: chain.iter().filter_map(WantedName::of).collect(),
        ..seen_by(census).await.0
    };
    BlockingRequest { lookup, profile: None }
}

pub(super) async fn script(read: &CaptureRead, server: Server) -> Captured {
    let sources = |read: &BlockingRead| vec![read.frame.snapshot.coverage.source.clone()];
    let mut session = server.answering(answers(server));
    if matches!(server, Server::Boxed(_)) {
        session = session.with_batch("@locks table", server.with_instance_proof(locks()));
    }
    capture(read, question(server).await, session, sources).await
}

pub(super) async fn statement_question(server: Server) -> StatementRequest {
    use culprit_protocol::activity::ChainMember;
    let mut lookup = question(server).await.lookup;
    let client = crate::activity::rows::record(&server.reports(&waiter())).unwrap().unwrap().facts;
    lookup.recorded = vec![RecordedWork::of(&ChainMember::of(&client)).unwrap()];
    StatementRequest(lookup)
}

pub(super) fn statement_answers(server: Server) -> Vec<Answer> {
    let mut replies = answers(server);
    let response = replies.iter_mut().find(|(matches, _)| matches.contains(&"sys.dm_exec_sql_text(")).unwrap();
    response.1 = vec![details(0, "SELECT id FROM dbo.orders")];
    replies
}
