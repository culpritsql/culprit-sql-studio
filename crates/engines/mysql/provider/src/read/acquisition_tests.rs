use super::*;
use culprit_protocol::connection::ConnectionSpec;
use culprit_read::{ReaderObservation, ReaderObserver};
use std::sync::Mutex;

#[derive(Default)]
struct CapturedReader {
    started: u32,
    checkpoints: Vec<(u32, Option<ClientReadMetrics>)>,
    settlement: Option<SourceShutdown>,
}

struct Observer(Arc<Mutex<CapturedReader>>);

impl ReaderObserver for Observer {
    fn reader_started(&self, owner: culprit_model::Engine) -> ReaderObservation {
        assert_eq!(owner.id(), culprit_mysql_portable::ID);
        self.0.lock().unwrap().started += 1;
        let checkpoint = self.0.clone();
        let settle = self.0.clone();
        ReaderObservation {
            checkpoint: Arc::new(move |queries, metrics| {
                checkpoint.lock().unwrap().checkpoints.push((queries, metrics))
            }),
            settle: Box::new(move |shutdown| settle.lock().unwrap().settlement = Some(shutdown)),
        }
    }

    fn untracked_enrichment(&self) {
        panic!("the owned reader does not use interactive enrichment")
    }
}

fn connector() -> Connector {
    Connector::new(&ConnectionSpec {
        engine: Some(culprit_mysql_knowledge::ID),
        host: "no-native-dispatch.invalid".into(),
        user: Some("monitor".into()),
        ..Default::default()
    })
    .unwrap()
}
#[tokio::test]
async fn observed_client_and_control_accounting_share_one_original_reader_and_allowance() {
    let captured = Arc::new(Mutex::new(CapturedReader::default()));
    let mut connector = connector();
    connector.observation = Some(Arc::new(Observer(captured.clone())));
    let budget = CollectionBudget { max_queries: 3, ..Default::default() };
    let mut reader = ReadSession::new(Arc::new(connector), budget.clone(), Scope::Server);
    let clone = reader.accounting.clone();
    clone.control_query("SELECT private_control_canary").complete(&Ok::<(), mysql_async::Error>(()), 0, 0);
    assert_eq!(reader.query_count(), 1);
    assert_eq!(reader.accounting.budget, budget);
    assert!(reader.peer.is_none());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let captured = captured.lock().unwrap();
    assert_eq!(captured.started, 1);
    let counts: Vec<_> = captured.checkpoints.iter().map(|(queries, _)| *queries).collect();
    assert!(!counts.is_empty());
    assert!(counts.into_iter().all(|queries| queries == 1));
    let metrics = captured.checkpoints.last().unwrap().1.as_ref().unwrap();
    assert_eq!(metrics.active_tasks, 0);
    assert_eq!(metrics.templates[0].completed_tasks, 1);
    assert_eq!(captured.settlement, Some(SourceShutdown::Quiescent));
}
#[test]
fn source_readers_with_no_normal_context_keep_their_original_telemetry_accounting() {
    let budget = CollectionBudget { max_queries: 3, ..Default::default() };
    let reader = ReadSession::new(Arc::new(connector()), budget.clone(), Scope::Server);
    assert_eq!(reader.accounting.budget, budget);
    assert!(reader.observation.is_none());
    assert!(reader.accounting.connection_work.as_ref().unwrap().snapshot().is_none());
    assert_eq!(reader.query_count(), 0);
    assert!(reader.peer.is_none());
    assert!(reader.accounting.observation.is_none());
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

/// One connection was stopped at its limit, and the other was lost before the server answered.
#[tokio::test]
async fn a_session_that_ended_keeps_saying_why() {
    use crate::{
        interruptions::{Behavior, TABLE},
        scripted_server::Server,
    };
    for (behavior, stop, shutdown) in [
        (Behavior::RunUntilStopped, CollectionStop::TimedOut, SourceShutdown::Quiescent),
        (Behavior::LoseConnection, CollectionStop::CancellationUnconfirmed, SourceShutdown::Unconfirmed),
    ] {
        let server = Server::start(behavior).await;
        let profile = culprit_read::NativeProfileGuard::new(Arc::new(Approved));
        let approved = culprit_mysql_knowledge::reads::capture::profile::Approved::EVERY;
        let connector = Connector::new(&ConnectionSpec {
            engine: Some(culprit_mysql_knowledge::ID),
            host: "127.0.0.1".into(),
            port: Some(server.port),
            user: Some("reader".into()),
            options: [("ssl-mode".to_owned(), "DISABLED".to_owned())].into(),
            ..Default::default()
        })
        .unwrap()
        .with_profile(crate::MysqlNativeProfile::new(profile.clone(), None).approved_for(approved));
        let budget = CollectionBudget { statement_timeout_ms: 500, ..Default::default() };
        let mut reader = ReadSession::new(Arc::new(connector), budget, Scope::Server);
        profile.check_connection(Some(1)).unwrap();
        let ended = reader.read(&format!("SELECT id FROM {TABLE}"), vec![], 1).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&ended), stop, "{ended:?}");
        assert_eq!(ended.diagnostic().is_some(), behavior == Behavior::LoseConnection, "{ended:?}");
        let later = profile.check_connection(None).unwrap_err();
        assert_eq!(CollectionStop::from_error(&later), stop);
        assert_eq!(later.diagnostic(), ended.diagnostic());
        assert_eq!(reader.close().await, shutdown);
    }
}

fn connector_to(server: &crate::scripted_server::Server) -> Arc<Connector> {
    let connector = Connector::new(&ConnectionSpec {
        engine: Some(culprit_mysql_knowledge::ID),
        host: "127.0.0.1".into(),
        port: Some(server.port),
        user: Some("reader".into()),
        options: [("ssl-mode".to_owned(), "DISABLED".to_owned())].into(),
        ..Default::default()
    });
    Arc::new(connector.unwrap())
}

#[tokio::test]
async fn a_slow_disk_under_the_record_costs_the_read_none_of_its_time() {
    use crate::interruptions::{Behavior, TABLE};
    let server = crate::scripted_server::Server::start(Behavior::Answer).await;
    let connector = connector_to(&server);
    connector.sessions.keep_in(culprit_read::slow_record::SlowRecord::taking(Duration::from_millis(2_500)));
    let budget = CollectionBudget { total_timeout_ms: 2_000, statement_timeout_ms: 1_900, ..Default::default() };
    let mut reader = ReadSession::new(connector, budget, Scope::Server);
    // The collector also saves that a read may be running, and nothing is asked until then.
    tokio::time::sleep(Duration::from_millis(2_100)).await;
    reader.read(&format!("SELECT id FROM {TABLE}"), vec![], 1).await.unwrap();
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_connection_is_written_down_before_its_first_read_and_can_be_asked_about() {
    use crate::{
        interruptions::{Behavior, TABLE},
        scripted_server::Server,
    };
    use culprit_protocol::lost_read::ReadEnd;
    let server = Server::start(Behavior::Answer).await;
    let connector = connector_to(&server);
    let read = async || {
        let mut reader = ReadSession::new(connector.clone(), CollectionBudget::default(), Scope::Server);
        for _ in 0..2 {
            reader.read(&format!("SELECT id FROM {TABLE}"), vec![], 1).await.unwrap();
        }
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        reader.query_count()
    };
    let without = read().await;
    let sent = server.log();
    assert!(!sent.iter().any(|sql| sql.contains("@@hostname")), "nobody writes it down: {sent:?}");

    let journal = Arc::new(culprit_read::QuestionSessions::default());
    connector.sessions.keep_in(journal.clone());
    assert_eq!(read().await, without, "a name isn't one of the operation's reads");
    let sent = server.log().split_off(sent.len());
    let first = |text: &str| sent.iter().position(|sql| sql.contains(text)).unwrap();
    assert_eq!(sent.iter().filter(|sql| sql.contains("@@hostname")).count(), 1, "{sent:?}");
    assert!(first("@@hostname") < first(TABLE), "{sent:?}");
    let sessions = journal.sessions();
    assert_eq!((sessions.known.len(), sessions.opening, sessions.unnamed), (1, 0, false));
    assert_eq!(crate::lost_read::check(&connector, &sessions).await.end, ReadEnd::Ended);
}

/// A connector to this server that names its connections in the journal.
fn recorded(port: u16) -> (Arc<Connector>, Arc<culprit_read::QuestionSessions>) {
    let connector = Connector::new(&ConnectionSpec {
        engine: Some(culprit_mysql_knowledge::ID),
        host: "127.0.0.1".into(),
        port: Some(port),
        user: Some("reader".into()),
        options: [("ssl-mode".to_owned(), "DISABLED".to_owned())].into(),
        ..Default::default()
    });
    let journal = Arc::new(culprit_read::QuestionSessions::default());
    let connector = connector.unwrap();
    connector.sessions.keep_in(journal.clone());
    (Arc::new(connector), journal)
}

/// MySQL's limit ends a `SELECT` that runs, and MariaDB's everything that runs. So the record has to say which statement
/// was on its way.
#[tokio::test]
async fn the_record_of_a_lost_read_says_whether_the_server_ends_its_last_statement() {
    use crate::{
        interruptions::{Behavior, TABLE},
        scripted_server::Server,
    };
    let select = format!("SELECT id FROM {TABLE}");
    // The limit of the scripted server, and its time-out for sending.
    let ends = Some(Duration::from_secs(20 + 60));
    for (behavior, sql, parameters, [mysql, mariadb]) in [
        (Behavior::LoseConnection, select.clone(), vec![], [ends, ends]),
        (Behavior::LoseConnection, format!("SHOW INDEX FROM {TABLE}"), vec![], [None, ends]),
        // Lost while the statement is prepared, and then while it runs.
        (Behavior::LoseConnection, format!("{select} WHERE id=?"), vec![Value::Int(1)], [None, None]),
        (Behavior::LoseAfterRow, format!("{select} WHERE id=?"), vec![Value::Int(1)], [ends, ends]),
    ] {
        for (version, ends) in [("8.4.0", mysql), ("11.8.0-MariaDB", mariadb)] {
            let server = Server::start_release(behavior, version).await;
            let (connector, journal) = recorded(server.port);
            let mut reader = ReadSession::new(connector, CollectionBudget::default(), Scope::Server);
            assert!(reader.read(&sql, parameters.clone(), 1).await.is_err());
            assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
            assert_eq!(journal.sessions().longest_statement(), ends, "{version} {behavior:?} {sql}");
        }
    }
}

/// It runs under another limit than the one that was read back, or under none.
#[tokio::test]
async fn no_limit_ends_the_own_statement_of_a_person() {
    use crate::{
        interruptions::{Behavior, TABLE},
        scripted_server::Server,
    };
    let (read, change) = (format!("SELECT id FROM {TABLE}"), format!("UPDATE {TABLE} SET id=1"));
    for (kind, sql) in [(StatementKind::Read, &read), (StatementKind::Preview, &read), (StatementKind::Change, &change)]
    {
        for version in ["8.4.0", "11.8.0-MariaDB"] {
            let server = Server::start_release(Behavior::LoseConnection, version).await;
            let (connector, journal) = recorded(server.port);
            assert!(statement(connector, sql.clone(), 1, kind).await.is_err());
            let sessions = journal.sessions();
            assert_eq!((sessions.known.len(), sessions.longest_statement()), (1, None), "{version} {sql}");
        }
    }
}

/// The same budget for a server that accepts no login and for one that answers no statement.
fn impatient() -> CollectionBudget {
    CollectionBudget { statement_timeout_ms: 200, total_timeout_ms: 200, ..Default::default() }
}

/// A read of a collector, or a statement that a person started and doesn't wait for.
async fn unanswered(connector: &Arc<Connector>, person: bool) -> SourceShutdown {
    if person {
        let left = statement(connector.clone(), "SELECT 1".into(), 1, StatementKind::Read);
        assert!(tokio::time::timeout(Duration::from_millis(200), left).await.is_err());
        return connector.source_shutdown();
    }
    let mut reader = ReadSession::new(connector.clone(), impatient(), Scope::Server);
    let error = reader.read("SELECT 1", vec![], 1).await.err().unwrap();
    let shutdown = reader.close().await;
    let stop = match shutdown {
        SourceShutdown::Quiescent => CollectionStop::NoConnection,
        SourceShutdown::Unconfirmed => CollectionStop::CancellationUnconfirmed,
    };
    assert_eq!(CollectionStop::from_error(&error), stop, "{error:?}");
    shutdown
}

#[tokio::test]
async fn a_server_that_never_answers_a_login_holds_nothing_and_gets_its_socket_closed() {
    use tokio::io::AsyncReadExt;
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (connector, journal) = recorded(silent.local_addr().unwrap().port());
    for person in [false, true, false] {
        assert_eq!(unanswered(&connector, person).await, SourceShutdown::Quiescent, "the next one may try");
        let (mut socket, _) = silent.accept().await.unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(5), socket.read(&mut [0; 16])).await;
        assert_eq!(closed.expect("the server can end what still waits").unwrap(), 0, "nothing was sent");
        let sessions = journal.sessions();
        assert_eq!((sessions.opening, sessions.known.len()), (0, 0));
    }
}

#[tokio::test]
async fn nobody_waits_for_a_login_that_a_person_has_stopped() {
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (connector, _) = recorded(silent.local_addr().unwrap().port());
    let read = statement(connector.clone(), "SELECT 1".into(), 1, StatementKind::Read);
    let stopped = culprit_read::stoppable(tokio::time::sleep(Duration::from_millis(100)), read);
    let answer = tokio::time::timeout(Duration::from_secs(5), stopped).await.unwrap();
    let error = answer.expect("the read says itself how it ended").unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
    assert_eq!(connector.source_shutdown(), SourceShutdown::Quiescent, "the next one may try");
}

#[tokio::test]
async fn a_first_statement_that_was_sent_and_never_answered_may_still_run() {
    for person in [false, true] {
        let server = crate::scripted_server::Server::start_mute().await;
        let (connector, journal) = recorded(server.port);
        assert_eq!(unanswered(&connector, person).await, SourceShutdown::Unconfirmed);
        assert_eq!(journal.sessions().opening, 1, "it never said who it is");
        assert!(connector.fence.start_work().is_err(), "nothing follows it");
        assert!(server.log().iter().any(|sql| sql.contains("VERSION()")), "{:?}", server.log());
    }
}

/// A scan waits for its last read as long as this takes, besides the read's own limit.
#[tokio::test]
async fn a_read_of_a_server_that_hangs_waits_only_for_the_limit_of_its_stop_and_nothing_is_asked_after_it() {
    use crate::{
        interruptions::{Behavior, TABLE},
        scripted_server::Server,
    };
    let server = Server::start(Behavior::NeverConfirm).await;
    let connector = connector_to(&server);
    let sql = format!("SELECT id FROM {TABLE}");
    let budget = CollectionBudget { statement_timeout_ms: 1_000, ..Default::default() };
    let limit = Duration::from_millis(budget.statement_timeout_ms.into());
    let stop = owned::ACKNOWLEDGEMENT_TIMEOUT;
    let asked = async || {
        let began = std::time::Instant::now();
        let mut reader = ReadSession::new(connector.clone(), budget.clone(), Scope::Server);
        let error = reader.read(&sql, vec![], 1).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
        assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
        began.elapsed()
    };
    let waited = asked().await;
    let busy_computer = Duration::from_secs(3);
    let at_most = limit + stop + Peer::DISCONNECT_TIMEOUT + busy_computer;
    assert!((stop..at_most).contains(&waited), "{waited:?}");
    let sent = server.log();
    assert!(sent.iter().any(|sql| sql.contains("KILL QUERY")), "{sent:?}");
    assert!(asked().await < stop, "nobody waits again for a server that is lost");
    assert_eq!(server.log(), sent);
}

/// The mark only helps to count Culprit's own sessions, but the rest of its line keeps a session from waiting for locks.
#[tokio::test]
async fn a_server_that_refuses_the_mark_still_gets_the_limit_for_locks_and_the_read_goes_on() {
    use crate::{
        interruptions::{Behavior, TABLE},
        scripted_server::Server,
    };
    let server = Server::start_except(culprit_mysql_knowledge::reads::session::OWN_SESSION, Behavior::Refuse).await;
    let mut reader = ReadSession::new(connector_to(&server), CollectionBudget::default(), Scope::Server);
    let rows = reader.read(&format!("SELECT id FROM {TABLE}"), vec![], 1).await.unwrap();
    assert_eq!(rows.len(), 1);
    let log = server.log();
    let limits: Vec<_> = log.iter().filter(|sql| sql.contains("SESSION lock_wait_timeout = 2")).collect();
    let [marked, plain] = limits.as_slice() else { panic!("{log:?}") };
    assert!(marked.contains("@culprit_session = 1") && !plain.contains("culprit_session"), "{limits:?}");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// With the plans of MySQL 9.7 in their new form, Culprit still has most of them. So no read ends because of that.
#[tokio::test]
async fn a_server_that_refuses_to_change_the_form_of_its_plans_still_gets_the_limit_for_locks_and_the_read_goes_on() {
    use crate::{
        interruptions::{Behavior, TABLE},
        scripted_server::Server,
    };
    let form = "explain_json_format_version";
    for person in [false, true] {
        let server = Server::start_except(form, Behavior::Refuse).await;
        let (connector, sql) = (connector_to(&server), format!("SELECT id FROM {TABLE}"));
        if person {
            statement(connector, sql, 1, StatementKind::Read).await.map(drop).unwrap();
        } else {
            let mut reader = ReadSession::new(connector, CollectionBudget::default(), Scope::Server);
            assert_eq!(reader.read(&sql, vec![], 1).await.unwrap().len(), 1);
            assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        }
        let log = server.log();
        let limits: Vec<_> = log.iter().filter(|sql| sql.contains("innodb_lock_wait_timeout = 2")).collect();
        let [refused, plain] = limits.as_slice() else { panic!("{log:?}") };
        assert!(refused.contains(form) && !plain.contains(form), "{limits:?}");
        assert!(plain.contains("information_schema_stats_expiry = 0"), "{limits:?}");
    }
}

/// A read of a collector never runs without the lines that protect the server. A person's statement needs only some of them.
#[tokio::test]
async fn a_read_ends_at_every_line_of_its_setup_that_the_server_refuses_and_a_person_only_at_a_required_one() {
    use crate::{
        interruptions::{Behavior, TABLE},
        scripted_server::Server,
    };
    let sql = format!("SELECT id FROM {TABLE}");
    for (line, is_required) in [("SESSION TRANSACTION READ ONLY", true), ("innodb_lock_wait_timeout", false)] {
        for person in [false, true] {
            let server = Server::start_except(line, Behavior::Refuse).await;
            let connector = connector_to(&server);
            let answer = if person {
                statement(connector, sql.clone(), 1, StatementKind::Read).await.map(drop)
            } else {
                ReadSession::new(connector, CollectionBudget::default(), Scope::Server)
                    .read(&sql, vec![], 1)
                    .await
                    .map(drop)
            };
            let goes_on = person && !is_required;
            assert_eq!(answer.is_ok(), goes_on, "{line}, person: {person}, {answer:?}");
            let was_sent = server.log().iter().any(|sent| sent.contains(TABLE));
            assert_eq!(was_sent, goes_on, "{line}, person: {person}, {:?}", server.log());
        }
    }
}

/// Only a refusal lets a session go on. After a stop or a time-out nobody waits for it any more, or the server has no time.
#[tokio::test]
async fn nothing_follows_a_line_of_the_setup_that_was_stopped_or_took_too_long() {
    use crate::{
        interruptions::{Behavior, TABLE},
        scripted_server::Server,
    };
    let mark = culprit_mysql_knowledge::reads::session::OWN_SESSION;
    for (behavior, stop) in
        [(Behavior::TimeOut, CollectionStop::TimedOut), (Behavior::RunUntilStopped, CollectionStop::Cancelled)]
    {
        let server = Server::start_except(mark, behavior).await;
        let read = statement(connector_to(&server), format!("SELECT id FROM {TABLE}"), 1, StatementKind::Read);
        let ended = async {
            match behavior {
                Behavior::RunUntilStopped => server.statement_started().await,
                _ => std::future::pending().await,
            }
        };
        let answer = tokio::time::timeout(Duration::from_secs(5), culprit_read::stoppable(ended, read)).await.unwrap();
        let error = answer.expect("the statement says itself how it ended").unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), stop, "{error:?}");
        let log = server.log();
        let marked = log.iter().position(|sent| sent.contains(mark)).unwrap();
        assert!(
            log[marked + 1..].iter().all(|sent| sent.contains("KILL QUERY") || sent.contains("PROCESSLIST")),
            "{log:?}"
        );
    }
}

/// The scan asks for the mark by its name, and counts nobody if the sessions set another one.
#[test]
fn each_session_sets_the_mark_that_the_scan_counts() {
    let mark = format!(", @{} = 1", culprit_mysql_knowledge::reads::session::OWN_SESSION);
    let marked: Vec<_> = crate::connect::SESSION_SETUP.into_iter().filter(|line| line.sql.contains(&mark)).collect();
    let [line] = marked.as_slice() else { panic!("one line has {mark}") };
    assert_eq!(line.otherwise.map(str::to_owned), Some(line.sql.replace(&mark, "")));
}
