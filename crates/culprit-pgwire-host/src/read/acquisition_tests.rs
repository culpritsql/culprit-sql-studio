use super::*;
use crate::fixture as engine_ids;
use culprit_protocol::connection::ConnectionSpec;
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_read::{ReaderObservation, ReaderObserver};
use std::sync::{Arc, Mutex};
fn connector() -> Connector {
    let roster = crate::fixture::roster();
    {
        let owner = roster.require(&engine_ids::POSTGRES).unwrap();
        Connector::new_in(
            &ConnectionSpec {
                engine: Some(engine_ids::POSTGRES),
                host: "no-native-dispatch.invalid".into(),
                user: Some("monitor".into()),
                ..Default::default()
            },
            owner,
            crate::policy::fixture(owner.id()),
        )
    }
    .unwrap()
}
#[derive(Default)]
struct Observations {
    counts: Arc<Mutex<Vec<u32>>>,
    shutdown: Arc<Mutex<Option<SourceShutdown>>>,
}
impl ReaderObserver<ClientReadMetrics> for Observations {
    fn reader_started(&self, owner: culprit_model::Engine) -> ReaderObservation<ClientReadMetrics> {
        assert_eq!(owner.id(), engine_ids::POSTGRES);
        let counts = self.counts.clone();
        let shutdown = self.shutdown.clone();
        ReaderObservation {
            checkpoint: Arc::new(move |count, work| {
                assert!(work.is_some_and(|metrics| metrics.is_valid()));
                counts.lock().unwrap().push(count);
            }),
            settle: Box::new(move |result| *shutdown.lock().unwrap() = Some(result)),
        }
    }
    fn untracked_enrichment(&self) {
        panic!("no enrichment was dispatched");
    }
}
impl crate::connect::WireObserver for Observations {
    fn untracked_cancellation(&self) {
        panic!("no cancellation was dispatched");
    }
}
#[tokio::test]
async fn closing_an_undispatched_application_reader_checkpoints_and_settles_once() {
    let observer = Arc::new(Observations::default());
    let scope = ApplicationReadScope::new();
    let mut reader = ReadSession::application(
        connector().with_observer(Some(observer.clone())),
        crate::connect::COLLECTOR,
        scope.clone(),
    );
    assert_eq!(reader.deadline(), scope.deadline);
    assert!(!reader.initialized);
    assert!(reader.client.is_none());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    drop(reader);
    assert_eq!(*observer.counts.lock().unwrap(), vec![0]);
    assert_eq!(*observer.shutdown.lock().unwrap(), Some(SourceShutdown::Quiescent));
}
#[test]
fn native_telemetry_constructor_keeps_its_original_budget_and_no_normal_observer() {
    let budget = CollectionBudget { max_queries: 7, ..Default::default() };
    let reader = ReadSession::new(connector(), budget.clone());
    assert_eq!(reader.budget, budget);
    assert!(reader.observation.is_none());
    assert!(reader.connection_work.as_ref().unwrap().snapshot().is_none());
    assert_eq!(reader.queries, 0);
    assert!(reader.client.is_none());
}

async fn reply(socket: &mut tokio::io::DuplexStream, error: Option<&[u8]>) {
    use culprit_pgwire::wire_fixture::message;
    use tokio::io::AsyncReadExt;
    assert_eq!(socket.read_u8().await.unwrap(), b'Q');
    let len = socket.read_u32().await.unwrap() as usize;
    socket.read_exact(&mut vec![0; len - 4]).await.unwrap();
    match error {
        Some(body) => message(socket, b'E', body).await,
        None => message(socket, b'C', b"SELECT 0\0").await,
    }
    message(socket, b'Z', b"I").await;
}

#[tokio::test]
async fn successful_reads_reuse_the_held_transport_and_shutdown_releases_it() {
    let (client, driver, mut socket) = culprit_pgwire::wire_fixture::connected_peer().await;
    let mut reader = ReadSession::new(connector(), CollectionBudget::default());
    reader.client = Some(client);
    reader.connection_generation = 1;
    let commands = async {
        reply(&mut socket, None).await; // Setup
        reply(&mut socket, None).await;
        reply(&mut socket, None).await;
    };
    let reads = async {
        assert!(reader.query("SELECT 1 WHERE FALSE", 1).await.unwrap().is_empty());
        assert_eq!(reader.connection_generation(), Some(1));
        assert!(reader.query("SELECT 2 WHERE FALSE", 1).await.unwrap().is_empty());
    };
    tokio::join!(commands, reads);
    assert_eq!(reader.queries, 3);
    assert_eq!(reader.connection_generation(), Some(1));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(reader.connection_generation(), None);
    drop(socket);
    driver.await.unwrap();
}

#[tokio::test]
async fn a_statement_that_the_server_cancelled_is_drained_and_a_collector_never_replaces_its_connection() {
    let (client, driver, mut socket) = culprit_pgwire::wire_fixture::connected_peer().await;
    let mut reader = ReadSession::new(connector(), CollectionBudget::default());
    reader.client = Some(client);
    reader.connection_generation = 1;
    reader.initialized = true;
    let cancelled = b"SERROR\0C57014\0Mcancelled\0\0";
    let (result, ()) = tokio::join!(reader.query("SELECT 1", 1), reply(&mut socket, Some(cancelled)));
    assert_eq!(result.err().unwrap().code, culprit_model::ErrorCode::Timeout);
    assert_no_replacement(&mut reader).await;
    drop(socket);
    driver.await.unwrap();
}

struct Approved;
impl culprit_read::NativeProfileApproval for Approved {
    fn approval_is_active(&self) -> bool {
        true
    }
    fn matches_native_context(&self, _: &culprit_protocol::NativeReadContext) -> bool {
        true
    }
}

#[tokio::test]
async fn a_session_that_ended_keeps_saying_why() {
    use culprit_model::error::{DatabaseCode, DatabaseFailure, FailureClass};
    let class = |error: &culprit_model::Error| error.diagnostic().and_then(|diagnostic| diagnostic.class);
    for answered in [true, false] {
        let (client, driver, mut socket) = culprit_pgwire::wire_fixture::connected_peer().await;
        let profile = culprit_read::NativeProfileGuard::new(Arc::new(Approved));
        let mut reader = ReadSession::new(connector(), CollectionBudget::default()).with_profile(profile.clone());
        reader.client = Some(client);
        reader.connection_generation = 1;
        reader.initialized = true;
        let server = async move {
            if answered {
                reply(&mut socket, Some(b"SERROR\0C57014\0Mcancelled\0\0")).await;
                Some(socket)
            } else {
                tokio::io::AsyncReadExt::read_u8(&mut socket).await.unwrap();
                None
            }
        };
        let (ended, socket) = tokio::join!(reader.query("SELECT 1", 1), server);
        let ended = ended.err().unwrap();
        let expected = if answered {
            FailureClass::Database { kind: DatabaseFailure::Cancelled, code: DatabaseCode::sql_state("57014") }
        } else {
            assert_eq!(CollectionStop::from_error(&ended), CollectionStop::CancellationUnconfirmed);
            FailureClass::Database { kind: DatabaseFailure::Unavailable, code: None }
        };
        assert_eq!(class(&ended), Some(expected));
        assert_eq!(class(&profile.check_connection(None).unwrap_err()), Some(expected));
        let read = NativeRead::stopped_read(&reader).unwrap();
        assert_eq!(read.statement.unwrap().template_id, culprit_model::plan::digest(b"SELECT 1"));
        assert_eq!(read.limit, None, "no time limit ended it");
        let shutdown = if answered { SourceShutdown::Quiescent } else { SourceShutdown::Unconfirmed };
        assert_eq!(reader.close().await, shutdown);
        drop(socket);
        let _ = driver.await;
    }
}

async fn assert_no_replacement(reader: &mut ReadSession) {
    assert_eq!(reader.connection_generation(), None);
    assert_eq!(refusal(reader), CollectionStop::SourceChanged);
    let next = reader.query("SELECT 2", 1).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&next), CollectionStop::SourceChanged);
    assert_eq!(reader.queries, 1);
    assert_eq!(reader.connection_generation, 1);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

fn application() -> ReadSession {
    ReadSession::application(connector(), crate::connect::COLLECTOR, ApplicationReadScope::new())
}

#[tokio::test]
async fn a_confirmed_stop_never_reopens_a_collector_or_profiled_session() {
    let collector = || ReadSession::new(connector(), CollectionBudget::default());
    for mut reader in [
        collector(),
        collector().under_scope(ApplicationReadScope::new()),
        application().with_profile(culprit_read::NativeProfileGuard::new(Arc::new(Approved))),
    ] {
        reader.connection_generation = 1;
        reader.queries = 1;
        reader.initialized = true;
        reader.active = Some(tokio::spawn(async {
            CompletedRead { client: None, result: Err(CollectionStop::Cancelled.error().into()), confirmed: true }
        }));
        let cancelled = reader.finish_active().await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&cancelled.error), CollectionStop::Cancelled);
        assert_no_replacement(&mut reader).await;
    }
}

fn refusal(reader: &ReadSession) -> CollectionStop {
    CollectionStop::from_error(&reader.admit().unwrap_err())
}

#[tokio::test]
async fn an_application_session_reconnects_only_after_a_stop_and_with_time_for_a_login() {
    let ended = |until: Duration| {
        let mut reader = application();
        reader.connection_generation = 1;
        reader.application_scope = Some(ApplicationReadScope::until(Instant::now() + until));
        reader
    };
    ended(CONNECT_TIMEOUT + Duration::from_secs(5)).admit().unwrap();
    assert_eq!(refusal(&ended(CONNECT_TIMEOUT)), CollectionStop::TimedOut);

    // The connection was lost between two statements. Nobody confirmed anything.
    let (client, driver, socket) = culprit_pgwire::wire_fixture::connected_peer().await;
    let mut reader = ended(CONNECT_TIMEOUT + Duration::from_secs(5));
    reader.client = Some(client);
    drop(socket);
    let _ = driver.await;
    assert!(!reader.connection_ended());
    assert_eq!(refusal(&reader), CollectionStop::SourceChanged);

    // A statement that may still run closes the source, also for a session that has never connected.
    let reader = ended(CONNECT_TIMEOUT + Duration::from_secs(5));
    reader.fence.mark_uncertain();
    assert_eq!(refusal(&reader), CollectionStop::CancellationUnconfirmed);
}

/// The server answers the second statement on a session of its own, with the same setup, once the first has stopped.
#[tokio::test]
async fn an_application_session_goes_on_after_a_statement_that_ran_out_of_time() {
    use culprit_pgwire::scripted_server::{Reply, Server};
    // Somebody else stops the first one, long before its limit. The others run into theirs.
    let (long, short) = (Duration::from_secs(20), Duration::from_millis(200));
    for (reply, limit) in [(Reply::Refuse("57014"), long), (Reply::MissFirstStop, short), (Reply::RefuseStops, short)] {
        let limits = SessionLimits { statement_timeout: limit, own_statements: true };
        let confirmed = reply != Reply::RefuseStops;
        let first = reply.clone();
        let server = Server::start(move |sql| if sql.contains("slow") { first.clone() } else { Reply::Empty }).await;
        let connector = crate::connect::loopback(server.port);
        let mut reader = ReadSession::application(connector.clone(), limits, ApplicationReadScope::new());
        let error = reader.query("slow", 1).await.unwrap_err();
        let next = reader.query("next", 1).await;
        let sent: Vec<_> = server.log().iter().map(|sent| sent.split_once(": ").unwrap().1.to_owned()).collect();
        let sessions: Vec<_> = server.log().iter().map(|sent| sent.split(": ").next().unwrap().to_owned()).collect();
        assert_eq!(sessions[..2], ["1", "1"]);
        assert!(sent[0].starts_with("SET default_transaction_read_only = on") && sent[1].contains("slow"), "{sent:?}");
        if confirmed {
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut, "{reply:?}");
            if limit == long {
                let kind = culprit_model::error::DatabaseFailure::Cancelled;
                let class = error.diagnostic().unwrap().class;
                assert!(
                    matches!(class, Some(culprit_model::error::FailureClass::Database { kind: said, .. }) if said == kind),
                    "{class:?}"
                );
                assert_eq!(error.hint.unwrap(), culprit_model::t!("provider.pgwire.error.cancelled_hint"));
            }
            assert!(next.unwrap().is_empty());
            assert_eq!(reader.connection_generation(), Some(2));
            assert_eq!(sent.len(), 4, "{sent:?}");
            assert_eq!(sent[2], sent[0]);
            assert!(sent[3].contains("next"), "{sent:?}");
            // Each request to stop took a connection too.
            assert!(sessions[2] == sessions[3] && sessions[2] != "1", "{sessions:?}");
        } else {
            assert_eq!(sent.len(), 2, "{sent:?}");
            for error in [error, next.unwrap_err()] {
                assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
            }
        }
        let shutdown = if confirmed { SourceShutdown::Quiescent } else { SourceShutdown::Unconfirmed };
        assert_eq!(reader.close().await, shutdown);
        assert_eq!(connector.source_shutdown(), shutdown);
    }
}

/// Nobody sent a request to stop it, so none can arrive late and hit the next statement.
#[tokio::test]
async fn a_session_goes_on_after_a_statement_that_the_server_ended_at_its_own_limit() {
    use culprit_pgwire::scripted_server::{Reply, Server};
    // The answer has to arrive within another tenth of it, also on a computer that runs many tests at once.
    const LIMIT: Duration = Duration::from_secs(3);
    let server =
        Server::start(|sql| if sql.contains("slow") { Reply::TimeOutAfter(LIMIT) } else { Reply::Empty }).await;
    let budget = CollectionBudget { statement_timeout_ms: LIMIT.as_millis() as u32, ..Default::default() };
    let mut reader = ReadSession::new(crate::connect::loopback(server.port), budget.clone());
    let late = reader.query("slow", 1).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&late), CollectionStop::TimedOut);
    assert_eq!(late.hint.unwrap(), culprit_model::t!("provider.pgwire.error.at_its_limit_hint"));
    assert_eq!(reader.connection_generation(), Some(1));
    assert!(reader.query("next", 1).await.unwrap().is_empty());
    assert_eq!(reader.connection_generation(), Some(1));
    assert_eq!(server.stops(), [""; 0], "the session didn't ask for a stop");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);

    // The server has a shorter limit since the last statement. It ends the next one at that time, and nobody else did.
    let longer = CollectionBudget { statement_timeout_ms: 5 * budget.statement_timeout_ms, ..budget.clone() };
    let mut reader = ReadSession::new(crate::connect::loopback(server.port), longer);
    reader.query("shorter limit", 1).await.unwrap();
    culprit_protocol::text_query::TimedQuery::server_stops_after(&mut reader, LIMIT);
    assert_eq!(CollectionStop::from_error(&reader.query("slow", 1).await.unwrap_err()), CollectionStop::TimedOut);
    assert_eq!(reader.connection_generation(), Some(1));

    // A caller that gives its statements less time than the server does has to stop them, and that ends the session.
    let mut reader = ReadSession::new(crate::connect::loopback(server.port), budget);
    culprit_protocol::text_query::TimedQuery::shorten_statements(&mut reader, LIMIT / 30);
    assert_eq!(CollectionStop::from_error(&reader.query("slow", 1).await.unwrap_err()), CollectionStop::TimedOut);
    assert_eq!(reader.connection_generation(), None);
}

/// The error ends the statement, and the session gets ready for the next one later. Nobody stops anything meanwhile.
#[tokio::test]
async fn a_session_that_gets_ready_late_after_an_error_goes_on() {
    use culprit_pgwire::scripted_server::{Reply, Server};
    const LIMIT: Duration = Duration::from_secs(3);
    // Longer than the server has for its error.
    const LATER: Duration = Duration::from_millis(800);
    let server = Server::start(|sql| match sql {
        sql if sql.contains("slow") => Reply::ReadyAfter(LATER, Reply::TimeOutAfter(LIMIT).into()),
        sql if sql.contains("refused") => Reply::ReadyAfter(LATER, Reply::Refuse("42501").into()),
        _ => Reply::Empty,
    })
    .await;
    let budget = CollectionBudget { statement_timeout_ms: LIMIT.as_millis() as u32, ..Default::default() };
    for (sql, with_a_list) in [("slow", false), ("refused", false), ("slow $1", true), ("refused $1", true)] {
        let mut reader = ReadSession::new(crate::connect::loopback(server.port), budget.clone());
        reader.query("first", 1).await.unwrap();
        let started = Instant::now();
        let error = match with_a_list {
            true => reader.query_array_rows(sql, ArrayParameter::Text(vec![]), 1).await.unwrap_err(),
            false => reader.query(sql, 1).await.unwrap_err(),
        };
        assert!(started.elapsed() >= LATER, "{sql}: the next statement doesn't wait for it");
        if sql.contains("slow") {
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
            assert_eq!(error.hint.unwrap(), culprit_model::t!("provider.pgwire.error.at_its_limit_hint"));
        } else {
            assert_eq!(error.code, culprit_model::ErrorCode::PermissionDenied);
        }
        assert_eq!(reader.connection_generation(), Some(1), "{sql}");
        assert!(reader.query("next", 1).await.unwrap().is_empty());
        assert_eq!(reader.connection_generation(), Some(1), "{sql}");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
    assert_eq!(server.stops(), [""; 0], "nothing ran that somebody could stop");
}

/// A server whose answer to "refused" is an error, and that never gets ready for the next statement of that session.
async fn never_ready() -> culprit_pgwire::scripted_server::Server {
    use culprit_pgwire::scripted_server::{Reply, Server};
    Server::start(|sql| match sql.contains("refused") {
        true => Reply::ReadyAfter(Duration::MAX, Reply::Refuse("42501").into()),
        false => Reply::Empty,
    })
    .await
}

/// It is closed then, and not later than the read may take. That is no statement of which nobody knows whether it runs.
#[tokio::test]
async fn a_session_that_never_gets_ready_after_an_error_is_closed_without_a_doubt() {
    use culprit_pgwire::READY_AFTER_ERROR;
    let server = never_ready().await;
    let budget = CollectionBudget { statement_timeout_ms: 1_000, total_timeout_ms: 1_000, ..Default::default() };
    let mut reader = ReadSession::new(crate::connect::loopback(server.port), budget);
    reader.query("first", 1).await.unwrap();
    let started = Instant::now();
    let error = reader.query("refused", 1).await.unwrap_err();
    assert!(started.elapsed() < READY_AFTER_ERROR, "it waited beyond the end of the read");
    assert_eq!(error.code, culprit_model::ErrorCode::PermissionDenied, "what the server said stays");
    assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some("pgwire.session.not_ready"));
    assert_eq!(reader.connection_generation(), None);
    server.left_behind().await;
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);

    // An application session opens another connection.
    let connector = crate::connect::loopback(server.port);
    let mut reader = ReadSession::application(connector, crate::connect::COLLECTOR, ApplicationReadScope::new());
    let started = Instant::now();
    reader.query("refused", 1).await.unwrap_err();
    assert!(started.elapsed() >= READY_AFTER_ERROR);
    assert!(reader.query("next", 1).await.unwrap().is_empty());
    assert_eq!(reader.connection_generation(), Some(2));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(server.stops(), [""; 0], "nothing ran that somebody could stop");
}

#[tokio::test]
async fn nobody_waits_for_a_session_whose_caller_has_left() {
    use culprit_pgwire::READY_AFTER_ERROR;
    let server = never_ready().await;
    let mut reader = ReadSession::new(crate::connect::loopback(server.port), CollectionBudget::default());
    reader.query("first", 1).await.unwrap();
    let started = Instant::now();
    let gives_up = tokio::time::timeout(Duration::from_millis(300), reader.query("refused", 1)).await;
    assert!(gives_up.is_err(), "the server got ready");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    server.left_behind().await;
    assert!(started.elapsed() < READY_AFTER_ERROR, "the session waited although nobody needs it any more");
    assert_eq!(server.stops(), [""; 0], "nothing ran that somebody could stop");
}

/// The server's error says that the statement has ended. A connection that breaks afterwards still counts as before.
#[tokio::test]
async fn a_connection_that_is_lost_after_an_error_leaves_a_doubt() {
    use culprit_pgwire::scripted_server::{Reply, Server};
    let server = Server::start(|sql| match sql.contains("refused") {
        true => Reply::RefuseAndLeave("57P01"),
        false => Reply::Empty,
    })
    .await;
    let mut reader = ReadSession::new(crate::connect::loopback(server.port), CollectionBudget::default());
    let error = reader.query("refused", 1).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
}

/// Our own stop ends the session anyway. The error proves the end of the statement, so nobody waits for more.
#[tokio::test]
async fn a_stopped_statement_has_ended_with_its_error() {
    use culprit_pgwire::scripted_server::{Reply, Server};
    let reply = |sql: &str| match sql.contains("slow") {
        true => Reply::ReadyAfter(Duration::MAX, Reply::RunUntilStopped.into()),
        false => Reply::Empty,
    };
    let server = Server::start(reply).await;
    let budget = CollectionBudget { statement_timeout_ms: 200, ..Default::default() };
    let mut reader = ReadSession::new(crate::connect::loopback(server.port), budget);
    let error = reader.query("slow", 1).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
    assert_eq!(server.stops(), ["asked"]);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// The server refuses a read with a list before it begins to run, for example for a function that it doesn't have.
#[tokio::test]
async fn a_session_goes_on_after_a_read_that_the_server_didnt_even_begin() {
    use culprit_pgwire::scripted_server::{Reply, Server};
    let server = Server::start(|sql| match sql.contains("unknown") {
        true => Reply::RefuseToPrepare("42883"),
        false => Reply::Empty,
    })
    .await;
    let mut reader = ReadSession::new(crate::connect::loopback(server.port), CollectionBudget::default());
    let list = || ArrayParameter::Text(vec!["a".into()]);
    let error = reader.query_array_rows("unknown $1", list(), 1).await.unwrap_err();
    assert_eq!(error.code, culprit_model::ErrorCode::Unsupported);
    assert!(reader.query_array_rows("known $1", list(), 1).await.unwrap().is_empty());
    assert_eq!(reader.connection_generation(), Some(1));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// The server doesn't end its statement at the limit, as on a connection that hangs. The session stops it a tenth later,
/// and that request to stop could still arrive late. So the session ends.
#[tokio::test]
async fn a_statement_that_goes_on_beyond_the_servers_limit_is_stopped_and_ends_the_session() {
    use culprit_pgwire::scripted_server::{Reply, Server};
    const LIMIT: Duration = Duration::from_millis(200);
    let server = Server::start(|sql| if sql.contains("slow") { Reply::RunUntilStopped } else { Reply::Empty }).await;
    let budget = CollectionBudget { statement_timeout_ms: LIMIT.as_millis() as u32, ..Default::default() };
    let mut reader = ReadSession::new(crate::connect::loopback(server.port), budget);
    reader.initialize().await.unwrap();
    let started = Instant::now();
    let late = reader.query("slow", 1).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&late), CollectionStop::TimedOut);
    assert!(started.elapsed() >= LIMIT + LIMIT / 10, "the server had its own time to end it");
    assert_eq!(server.stops().len(), 1);
    assert_eq!(reader.connection_generation(), None);
    let next = reader.query("next", 1).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&next), CollectionStop::SourceChanged);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// Each of them may take a tenth longer than the server's limit, but all of them together no longer than the read.
#[tokio::test]
async fn many_slow_statements_never_take_longer_than_the_whole_read_may() {
    use culprit_pgwire::scripted_server::{Reply, Server};
    let server = Server::start(|sql| if sql.contains("slow") { Reply::RunUntilStopped } else { Reply::Empty }).await;
    let budget = CollectionBudget { statement_timeout_ms: 1_000, total_timeout_ms: 1_000, ..Default::default() };
    let mut reader = ReadSession::new(crate::connect::loopback(server.port), budget);
    assert!(reader.statement_time().unwrap() <= Duration::from_secs(1), "the read ends before the tenth begins");
    assert_eq!(CollectionStop::from_error(&reader.query("slow", 1).await.unwrap_err()), CollectionStop::TimedOut);
    let nothing_left = reader.statement_time().unwrap_err();
    assert_eq!(CollectionStop::from_error(&nothing_left), CollectionStop::TimedOut);

    let budget = CollectionBudget { statement_timeout_ms: 1_000, total_timeout_ms: 60_000, ..Default::default() };
    let reader = ReadSession::new(crate::connect::loopback(server.port), budget);
    assert_eq!(reader.statement_time().unwrap(), Duration::from_millis(1_100));
}

/// A server that waits for others can end a statement long after its limit. This side waits for that only as long as the
/// read may take, and after two of them there isn't more time than after one.
#[tokio::test]
async fn two_statements_that_the_server_ends_late_never_take_longer_than_the_whole_read_may() {
    use culprit_pgwire::scripted_server::{Reply, Server};
    const LATE: Duration = Duration::from_secs(2);
    let server = Server::start(|sql| if sql.contains("slow") { Reply::TimeOutAfter(LATE) } else { Reply::Empty }).await;
    let budget = CollectionBudget { statement_timeout_ms: 1_000, total_timeout_ms: 3_000, ..Default::default() };
    let mut reader = ReadSession::new(crate::connect::loopback(server.port), budget);
    reader.server_may_answer_after(Duration::from_secs(60));
    assert_eq!(CollectionStop::from_error(&reader.query("slow", 1).await.unwrap_err()), CollectionStop::TimedOut);
    assert_eq!((reader.connection_generation(), server.stops().len()), (Some(1), 0), "the server ended it");
    assert!(reader.statement_time().unwrap() <= Duration::from_secs(1), "the first one took two of the three seconds");
    assert_eq!(CollectionStop::from_error(&reader.query("slow", 1).await.unwrap_err()), CollectionStop::TimedOut);
    assert_eq!(CollectionStop::from_error(&reader.statement_time().unwrap_err()), CollectionStop::TimedOut);
    assert_eq!(reader.connection_generation(), None);

    // The next statement has its usual time again.
    let budget = CollectionBudget { statement_timeout_ms: 1_000, total_timeout_ms: 60_000, ..Default::default() };
    let mut reader = ReadSession::new(crate::connect::loopback(server.port), budget);
    reader.server_may_answer_after(Duration::from_secs(5));
    assert_eq!(reader.statement_time().unwrap(), Duration::from_millis(5_500));
    reader.server_may_answer_after(Duration::ZERO);
    assert_eq!(reader.statement_time().unwrap(), Duration::from_millis(1_100));
}

/// A caller with a deadline of its own drops the read. Its statement was stopped, and only a session that may go on
/// waits for the end of it.
#[tokio::test]
async fn a_read_that_its_caller_gave_up_doesnt_cost_the_next_one() {
    use culprit_pgwire::scripted_server::{Reply, Server};
    for continues in [true, false] {
        let answer = |sql: &str| if sql.contains("slow") { Reply::RunUntilStopped } else { Reply::Empty };
        let server = Server::start(answer).await;
        let mut reader = ReadSession::new(crate::connect::loopback(server.port), CollectionBudget::default());
        reader.initialize().await.unwrap();
        if continues {
            reader = reader.continuing_after_a_stop();
        }
        let gave_up = tokio::time::timeout(Duration::from_millis(200), reader.query("slow", 1)).await;
        assert!(gave_up.is_err());
        let next = reader.query("next", 1).await;
        if continues {
            assert!(next.unwrap().is_empty());
            assert_eq!(reader.connection_generation(), Some(2));
            let work_mem = server.log().iter().filter(|sent| sent.contains("work_mem")).count();
            assert_eq!(work_mem, 2, "both connections have the settings of a scan");
        } else {
            assert_eq!(CollectionStop::from_error(&next.unwrap_err()), CollectionStop::CancellationUnconfirmed);
        }
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

/// The messages that a server got, without the number of their session.
fn messages(server: &culprit_pgwire::scripted_server::Server) -> Vec<String> {
    server.log().iter().map(|sent| sent.split_once(": ").unwrap().1.to_owned()).collect()
}

#[tokio::test]
async fn only_an_engine_that_asks_for_it_gets_a_statement_in_front_of_each_read_without_a_parameter() {
    use culprit_pgwire::{
        rows::{TAG, monitoring, tagged},
        scripted_server::{Reply, Server},
    };
    let read = |sql: &str| tagged(&monitoring(sql));
    for (engine, before) in [
        (engine_ids::POSTGRES, String::new()),
        (engine_ids::YUGABYTE, format!("SET default_transaction_read_only = on\n{TAG}; ")),
    ] {
        let server = Server::start(|_| Reply::Empty).await;
        let connector = crate::connect::loopback_of(engine, server.port);
        let scope = ApplicationReadScope::new();
        for mut reader in [
            ReadSession::new(connector.clone(), CollectionBudget::default()),
            ReadSession::application(connector.clone(), crate::connect::COLLECTOR, scope),
        ] {
            let earlier = server.log().len();
            let setup = tagged(&monitoring(&reader.setup_sql()));
            reader.query("SELECT 1", 1).await.unwrap();
            reader.query_array_rows("SELECT $1", ArrayParameter::Text(vec![]), 1).await.unwrap();
            reader.begin_stream("SELECT 2", 1).await.unwrap();
            assert!(reader.next_batch().await.unwrap().complete);
            assert_eq!(reader.queries, 4, "the setup and three reads");
            let expected = [
                setup,
                format!("{before}{}", read("SELECT 1")),
                read("SELECT $1"),
                format!("{before}{}", read("SELECT 2")),
            ];
            assert_eq!(messages(&server)[earlier..], expected);
            assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        }
    }
}

#[tokio::test]
async fn the_version_is_known_from_the_login_without_a_statement() {
    use culprit_pgwire::scripted_server::{Reply, Server, VERSION};
    let server = Server::start(|_| Reply::Empty).await;
    let mut reader = ReadSession::new(crate::connect::loopback(server.port), CollectionBudget::default());
    assert_eq!(reader.server_version().await.unwrap().as_deref(), Some(VERSION));
    let setup_only = culprit_protocol::text_query::SESSION_SETUP_QUERIES;
    let setup = reader.queries;
    reader.query("SELECT rows", 1).await.unwrap();
    assert_eq!((setup, reader.queries), (setup_only, setup_only + 1));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// How often the server got a read whose answers are these, and what the caller got.
async fn asked(
    engine: culprit_model::EngineId,
    session: impl Fn(Connector) -> ReadSession,
    answers: [culprit_pgwire::scripted_server::Reply; 2],
) -> (usize, std::result::Result<usize, Option<String>>) {
    use culprit_pgwire::scripted_server::{Reply, Server};
    let answers = Mutex::new(answers.into_iter());
    let server = Server::start(move |sql| match sql.contains("sizes") {
        true => answers.lock().unwrap().next().unwrap(),
        false => Reply::Empty,
    })
    .await;
    let mut reader = session(crate::connect::loopback_of(engine, server.port));
    let answer = reader.query_with_state("sizes", 5).await;
    assert!(reader.query("next", 1).await.is_ok() || reader.queries == reader.budget.max_queries);
    assert_eq!(reader.connection_generation(), Some(1), "all on one session");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let times = messages(&server).iter().filter(|sent| sent.contains("sizes")).count();
    (times, answer.map(|rows| rows.len()).map_err(|failure| failure.sql_state.map(|state| state.code().into())))
}

#[tokio::test]
async fn a_read_is_sent_once_more_only_after_an_error_that_its_engine_names() {
    use culprit_pgwire::scripted_server::Reply::{Refuse, RefuseAfterRow, Row};
    use engine_ids::{POSTGRES, YUGABYTE};
    let row = || Row("total", "8".into());
    let scan = |connector| ReadSession::new(connector, CollectionBudget::default()).continuing_after_a_stop();
    let error = |state: &str| Err(Some(state.to_owned()));
    assert_eq!(asked(YUGABYTE, scan, [Refuse("XX000"), row()]).await, (2, Ok(1)));
    // Never a third time, and the reason is the first one.
    assert_eq!(asked(YUGABYTE, scan, [Refuse("XX000"), Refuse("42501")]).await, (2, error("XX000")));
    // Here it can mean damaged data.
    assert_eq!(asked(POSTGRES, scan, [Refuse("XX000"), row()]).await, (1, error("XX000")));
    assert_eq!(asked(YUGABYTE, scan, [Refuse("42501"), row()]).await, (1, error("42501")));
    assert_eq!(asked(YUGABYTE, scan, [RefuseAfterRow("XX000"), row()]).await, (1, error("XX000")));
    // Every query of a collector's read is planned, and so is the last one that any read may send.
    let collector = |connector| ReadSession::new(connector, CollectionBudget::default());
    assert_eq!(asked(YUGABYTE, collector, [Refuse("XX000"), row()]).await, (1, error("XX000")));
    let two = CollectionBudget { max_queries: 2, ..Default::default() };
    let last = |connector| ReadSession::new(connector, two.clone()).continuing_after_a_stop();
    assert_eq!(asked(YUGABYTE, last, [Refuse("XX000"), row()]).await, (1, error("XX000")));
}

/// So what asked for it can go on without it.
#[tokio::test]
async fn a_function_that_our_own_read_doesnt_find_is_one_that_the_server_doesnt_have() {
    use culprit_model::ErrorCode::{InvalidInput, Unsupported};
    use culprit_pgwire::scripted_server::{Reply, Server};
    for (state, own) in [("42883", Unsupported), ("42703", InvalidInput)] {
        let server =
            Server::start(move |sql| if sql.contains("asks") { Reply::Refuse(state) } else { Reply::Empty }).await;
        let connector = crate::connect::loopback(server.port);
        let mut reader = ReadSession::new(connector.clone(), CollectionBudget::default());
        assert_eq!(reader.query("SELECT asks", 1).await.unwrap_err().code, own);
        let values = ArrayParameter::Text(vec![]);
        assert_eq!(reader.query_array_rows("SELECT asks, $1", values, 1).await.unwrap_err().code, own);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        let session = connector.connect_observed(crate::INTERACTIVE).await.unwrap();
        let person = crate::executor::run_in_transaction(session.client(), "SELECT asks", 1, false).await;
        assert_eq!(person.unwrap_err().code, InvalidInput, "a person can correct their statement");
    }
}

/// All sessions of an operation share one number of queries. One too many would end the operation with another reason.
#[tokio::test]
async fn a_read_without_a_query_left_for_a_second_time_ends_with_its_own_error() {
    use culprit_pgwire::scripted_server::{Reply, Server};
    for (left, times) in [(2, 1), (3, 2)] {
        let server = Server::start(|sql| match sql.contains("sizes") {
            true => Reply::Refuse("XX000"),
            false => Reply::Empty,
        })
        .await;
        let connector = crate::connect::loopback_of(engine_ids::YUGABYTE, server.port);
        let scope = ApplicationReadScope::new();
        for _ in left..application::APPLICATION_QUERY_LIMIT {
            scope.start().unwrap();
        }
        let mut reader = ReadSession::application(connector, crate::connect::COLLECTOR, scope.clone());
        let answer = reader.query("sizes", 5).await;
        assert_eq!(messages(&server).iter().filter(|sent| sent.contains("sizes")).count(), times);
        let error = reader.finish(answer).await.unwrap_err();
        assert!(error.message.contains("XX000"), "{left} queries left: {error:?}");
        assert!(scope.finish().is_ok(), "the other sessions of the operation go on");
    }
}

/// The server refuses every other statement of a block that has failed.
#[tokio::test]
async fn a_read_in_a_block_of_ours_is_never_sent_once_more() {
    use culprit_pgwire::scripted_server::{Reply, Server};
    let server = Server::start(|sql| match sql {
        sql if sql.contains("sizes") => Reply::Refuse("XX000"),
        _ => Reply::Empty,
    })
    .await;
    let connector = crate::connect::loopback_of(engine_ids::YUGABYTE, server.port);
    let mut reader = ReadSession::new(connector, CollectionBudget::default()).continuing_after_a_stop();
    let error = crate::trust::on_catalog(&mut reader, |reader| Box::pin(reader.query("sizes", 5))).await.unwrap_err();
    assert!(error.message.contains("XX000"), "{error:?}");
    let sent: Vec<_> = messages(&server).iter().map(|sent| sent.contains("sizes")).collect();
    assert_eq!(sent, [false, false, true, false], "the setup, the block, one read and the end of the block");
    assert_eq!(reader.queries, 4);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_read_that_is_sent_once_more_has_only_the_time_that_is_left() {
    use culprit_pgwire::scripted_server::{Reply, Server};
    let answers = Mutex::new([Reply::Refuse("XX000"), Reply::RunUntilStopped].into_iter());
    let server = Server::start(move |sql| match sql.contains("sizes") {
        true => answers.lock().unwrap().next().unwrap(),
        false => Reply::Empty,
    })
    .await;
    let connector = crate::connect::loopback_of(engine_ids::YUGABYTE, server.port);
    let budget = CollectionBudget { statement_timeout_ms: 60_000, total_timeout_ms: 1_000, ..Default::default() };
    let mut reader = ReadSession::new(connector, budget).continuing_after_a_stop();
    let started = Instant::now();
    let error = reader.query("sizes", 5).await.unwrap_err();
    assert!(started.elapsed() < Duration::from_secs(30), "{:?}", started.elapsed());
    assert!(error.message.contains("XX000"), "the first error says what happened: {error:?}");
    assert_eq!(server.stops(), ["asked"]);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// Nobody knows whether the first statement still runs. That must never look like an ordinary timeout, after which the
/// caller may ask again.
#[tokio::test]
async fn a_read_that_its_caller_gave_up_and_that_may_still_run_lets_nothing_follow_it() {
    use culprit_pgwire::scripted_server::{Reply, Server};
    let server = Server::start(|sql| if sql.contains("slow") { Reply::RefuseStops } else { Reply::Empty }).await;
    let connector = crate::connect::loopback(server.port);
    let mut reader = ReadSession::new(connector.clone(), CollectionBudget::default()).continuing_after_a_stop();
    reader.initialize().await.unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(200), reader.query("slow", 1)).await.is_err());
    for _ in 0..2 {
        let next = reader.query("next", 1).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&next), CollectionStop::CancellationUnconfirmed);
    }
    assert!(server.log().iter().all(|sent| !sent.contains("next")), "{:?}", server.log());
    assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(connector.source_shutdown(), SourceShutdown::Unconfirmed);
}

#[tokio::test]
async fn a_refused_login_isnt_tried_again_by_the_next_read() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let logins = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let counted = logins.clone();
    let server = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            drop(socket);
        }
    });
    let mut reader = ReadSession::application(
        crate::connect::loopback(port),
        crate::connect::COLLECTOR,
        ApplicationReadScope::new(),
    );
    let first = reader.query("SELECT 1", 1).await.unwrap_err();
    let tried = logins.load(Ordering::SeqCst);
    assert!(tried > 0);
    let second = reader.query("SELECT 2", 1).await.unwrap_err();
    assert_eq!((second.code, second.message), (first.code, first.message));
    assert_eq!(logins.load(Ordering::SeqCst), tried);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    server.abort();
}

/// A reader whose statement runs into its limit on a server that treats it like this.
async fn stopped(
    reply: culprit_pgwire::scripted_server::Reply,
) -> (Vec<&'static str>, culprit_model::Error, SourceShutdown) {
    use culprit_pgwire::scripted_server::{Reply, Server};
    let server = Server::start(move |sql| if sql.contains("pg_sleep") { reply.clone() } else { Reply::Empty }).await;
    let budget = CollectionBudget { statement_timeout_ms: 200, ..Default::default() };
    let mut reader = ReadSession::new(crate::connect::loopback(server.port), budget);
    let error = reader.execute("SELECT pg_sleep(60)", 1).await.unwrap_err();
    let shutdown = reader.close().await;
    // A request that comes late, or that nobody dropped, shows by now.
    tokio::time::sleep(Duration::from_secs(1)).await;
    (server.stops(), error, shutdown)
}

#[tokio::test]
async fn a_read_asks_to_stop_until_the_reply_ends_and_not_longer() {
    use culprit_pgwire::scripted_server::Reply;
    let cases = [
        (Reply::MissFirstStop, vec!["asked", "asked"]),
        (Reply::HangFirstStop, vec!["left", "asked"]),
        (Reply::EndDuringFirstStop, vec!["left"]),
    ];
    let cases = cases.map(|(reply, expected)| async move {
        let (stops, error, shutdown) = stopped(reply.clone()).await;
        assert_eq!(stops, expected, "{reply:?}");
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
        assert_eq!(shutdown, SourceShutdown::Quiescent);
    });
    futures_util::future::join_all(cases).await;
}

#[tokio::test]
async fn an_unconfirmed_stop_says_that_no_request_got_through() {
    let (stops, error, shutdown) = stopped(culprit_pgwire::scripted_server::Reply::RefuseStops).await;
    assert!(stops.len() > 1 && stops.iter().all(|stop| *stop == "refused"), "{stops:?}");
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some("pgwire.stop.not_delivered"));
    assert_eq!(shutdown, SourceShutdown::Unconfirmed);
}

/// The error of a read of a collector, and what is left of it on the server.
async fn impatient(connector: &Connector) -> (culprit_model::Error, SourceShutdown) {
    let budget = CollectionBudget { statement_timeout_ms: 200, total_timeout_ms: 200, ..Default::default() };
    let mut reader = ReadSession::new(connector.clone(), budget);
    let error = reader.query("SELECT 1", 1).await.unwrap_err();
    (error, reader.close().await)
}

/// The same for a person, who leaves before the server has answered.
async fn left(connector: &Connector) -> SourceShutdown {
    let session = connector.connect_settled(crate::connect::INTERACTIVE);
    assert!(tokio::time::timeout(Duration::from_millis(200), session).await.is_err());
    connector.source_shutdown()
}

#[tokio::test]
async fn a_server_that_never_answers_a_login_holds_nothing_and_gets_its_socket_closed() {
    use tokio::io::AsyncReadExt;
    for engine in [engine_ids::POSTGRES, engine_ids::YUGABYTE] {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = silent.local_addr().unwrap();
        let connector = crate::connect::loopback_of(engine, address.port());
        for person in [false, true, false] {
            let journal = Arc::new(culprit_read::QuestionSessions::default());
            connector.sessions.keep_in(journal.clone());
            if person {
                assert_eq!(left(&connector).await, SourceShutdown::Quiescent, "the next one may try");
            } else {
                let (error, shutdown) = impatient(&connector).await;
                assert_eq!(shutdown, SourceShutdown::Quiescent, "the next one may try");
                assert_eq!(CollectionStop::from_error(&error), CollectionStop::NoConnection, "{error:?}");
                let says = format!("{address} didn't accept a connection within ");
                assert!(error.message.starts_with(&says), "{}", error.message);
                assert_eq!(journal.sessions().opening, 0);
            }
            let (mut socket, _) = silent.accept().await.unwrap();
            let mut sent = Vec::new();
            let closed = tokio::time::timeout(Duration::from_secs(5), socket.read_to_end(&mut sent)).await;
            closed.expect("the server can end what still waits").unwrap();
            assert_eq!(sent.len(), 8, "only the request for TLS");
        }
    }
}

#[tokio::test]
async fn nobody_waits_for_a_login_that_a_person_has_stopped() {
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let connector = crate::connect::loopback(silent.local_addr().unwrap().port());
    for collector in [false, true] {
        let read = async {
            if collector {
                return ReadSession::new(connector.clone(), CollectionBudget::default())
                    .query("SELECT 1", 1)
                    .await
                    .map(drop);
            }
            connector.connect_settled(crate::connect::INTERACTIVE).await.map(drop)
        };
        let stopped = culprit_read::stoppable(tokio::time::sleep(Duration::from_millis(100)), read);
        let answer = tokio::time::timeout(Duration::from_secs(5), stopped).await.unwrap();
        let error = answer.expect("the read says itself how it ended").unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
        assert_eq!(connector.source_shutdown(), SourceShutdown::Quiescent, "the next one may try");
    }
}

#[tokio::test]
async fn settings_that_were_sent_and_never_answered_may_still_run() {
    use culprit_pgwire::scripted_server::{Reply, Server};
    let cases = [engine_ids::POSTGRES, engine_ids::YUGABYTE]
        .into_iter()
        .flat_map(|engine| [(engine.clone(), false), (engine, true)]);
    let cases = cases.map(|(engine, person)| async move {
        let server = Server::start(|_| Reply::NeverConfirm).await;
        let connector = crate::connect::loopback_of(engine, server.port);
        if person {
            assert_eq!(left(&connector).await, SourceShutdown::Unconfirmed);
        } else {
            let (error, shutdown) = impatient(&connector).await;
            assert_eq!(shutdown, SourceShutdown::Unconfirmed);
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed, "{error:?}");
        }
        assert_eq!(connector.source_shutdown(), SourceShutdown::Unconfirmed, "nothing follows it");
        assert!(server.log()[0].contains("SET default_transaction_read_only"), "{:?}", server.log());
    });
    futures_util::future::join_all(cases).await;
}

#[test]
fn abandoning_setup_closes_admission_only_after_the_server_can_run_our_statements() {
    for (step, shutdown) in [
        (ConnectionStep::Connecting, SourceShutdown::Quiescent),
        (ConnectionStep::SigningIn, SourceShutdown::Quiescent),
        (ConnectionStep::SettingUp, SourceShutdown::Unconfirmed),
    ] {
        let mut reader = ReadSession::new(connector(), CollectionBudget::default());
        let fence = reader.fence.clone();
        let opening = Connecting::to("fixture");
        assert!(opening.reached(step));
        reader.connecting = Some(opening);
        drop(reader);
        assert_eq!(fence.shutdown(), shutdown, "{step:?}");
    }
}
