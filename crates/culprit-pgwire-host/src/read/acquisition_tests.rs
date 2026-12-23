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
    assert_eq!(reader.deadline, scope.deadline);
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
async fn a_server_cancelled_statement_is_drained_but_never_replaced() {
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
            FailureClass::Database { kind: DatabaseFailure::Other, code: DatabaseCode::sql_state("57014") }
        } else {
            assert_eq!(CollectionStop::from_error(&ended), CollectionStop::CancellationUnconfirmed);
            FailureClass::Database { kind: DatabaseFailure::Unavailable, code: None }
        };
        assert_eq!(class(&ended), Some(expected));
        assert_eq!(class(&profile.check_connection(None).unwrap_err()), Some(expected));
        let shutdown = if answered { SourceShutdown::Quiescent } else { SourceShutdown::Unconfirmed };
        assert_eq!(reader.close().await, shutdown);
        drop(socket);
        let _ = driver.await;
    }
}

async fn assert_no_replacement(reader: &mut ReadSession) {
    assert_eq!(reader.connection_generation(), None);
    assert_eq!(CollectionStop::from_error(&reader.admit().unwrap_err()), CollectionStop::SourceChanged);
    let next = reader.query("SELECT 2", 1).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&next), CollectionStop::SourceChanged);
    assert_eq!(reader.queries, 1);
    assert_eq!(reader.connection_generation, 1);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn confirmed_local_interruption_never_reopens_a_telemetry_or_application_session() {
    for mut reader in [
        ReadSession::new(connector(), CollectionBudget::default()),
        ReadSession::application(connector(), crate::connect::COLLECTOR, ApplicationReadScope::new()),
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

/// A reader whose statement runs into its limit on a server that treats it like this.
async fn stopped(
    reply: culprit_pgwire::scripted_server::Reply,
) -> (Vec<&'static str>, culprit_model::Error, SourceShutdown) {
    use culprit_pgwire::scripted_server::{Reply, Server};
    let server = Server::start(move |sql| if sql.contains("pg_sleep") { reply.clone() } else { Reply::Empty }).await;
    let roster = crate::fixture::roster();
    let owner = roster.require(&engine_ids::POSTGRES).unwrap();
    let spec = ConnectionSpec {
        engine: Some(engine_ids::POSTGRES),
        host: "127.0.0.1".into(),
        port: Some(server.port),
        user: Some("monitor".into()),
        options: [("sslmode".into(), "prefer".into())].into(),
        ..Default::default()
    };
    let connector = Connector::new_in(&spec, owner, crate::policy::fixture(owner.id())).unwrap();
    let budget = CollectionBudget { statement_timeout_ms: 200, ..Default::default() };
    let mut reader = ReadSession::new(connector, budget);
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
    for (reply, expected) in cases {
        let (stops, error, shutdown) = stopped(reply.clone()).await;
        assert_eq!(stops, expected, "{reply:?}");
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
        assert_eq!(shutdown, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn an_unconfirmed_stop_says_that_no_request_got_through() {
    let (stops, error, shutdown) = stopped(culprit_pgwire::scripted_server::Reply::RefuseStops).await;
    assert!(stops.len() > 1 && stops.iter().all(|stop| *stop == "refused"), "{stops:?}");
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert_eq!(error.diagnostic().unwrap().locator(), Some("pgwire.stop.not_delivered"));
    assert_eq!(shutdown, SourceShutdown::Unconfirmed);
}
