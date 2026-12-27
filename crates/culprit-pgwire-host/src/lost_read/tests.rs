use crate::{
    INTERACTIVE, NativeRead, QueryRead, ReadSession,
    connect::{loopback, loopback_of},
    fixture::{POSTGRES, YUGABYTE},
};
use culprit_model::Result;
use culprit_pgwire::scripted_server::{Reply, Server};
use culprit_protocol::{
    CollectionBudget, SourceShutdown,
    lost_read::{EndUnknown, ReadCheck, ReadEnd, RecordedSession, RecordedSessions, SessionJournal, StatementKind},
    text_query::{MeteredQuery as _, SESSION_SETUP_QUERIES},
};
use culprit_read::slow_record::SlowRecord;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

/// What was written down, and how many statements the server had by then.
struct Journal {
    server: Arc<Server>,
    written: Mutex<Vec<(String, usize)>>,
    /// Whether the last session had a limit that its server read back.
    limited: Mutex<Option<bool>>,
}

impl Journal {
    fn of(server: &Arc<Server>) -> Arc<Self> {
        Arc::new(Self { server: server.clone(), written: Mutex::default(), limited: Mutex::default() })
    }
    fn write(&self, what: String) {
        self.written.lock().unwrap().push((what, self.server.log().len()));
    }
}

#[async_trait::async_trait]
impl SessionJournal for Journal {
    async fn opening(&self) -> Result<()> {
        self.write("opening".into());
        Ok(())
    }
    async fn opened(&self, session: Option<RecordedSession>) -> Result<()> {
        let limited = session.as_ref().is_some_and(|session| session.limit().is_some());
        *self.limited.lock().unwrap() = Some(limited);
        self.write(session.map_or("unnamed".into(), |session| session.as_str().to_owned()));
        Ok(())
    }
    async fn sending(&self, _: &RecordedSession, _: StatementKind) -> Result<()> {
        unreachable!("the limit of this family ends every statement")
    }
    async fn nothing_sent(&self) {
        self.write("nothing sent".into());
    }
    fn names(&self, _: &RecordedSession) -> bool {
        unreachable!("no session is used by two operations")
    }
    fn waited(&self) -> Duration {
        Duration::ZERO
    }
}

/// A server that answers `who` with its own name or without it, unless it refuses to name itself.
async fn server(who: Reply, ended: Reply) -> Arc<Server> {
    server_that_answers(who.clone(), who, ended).await
}

async fn server_that_answers(with_server: Reply, who: Reply, ended: Reply) -> Arc<Server> {
    let script = move |sql: &str| match sql {
        sql if sql.contains("who, server") => with_server.clone(),
        sql if sql.contains("who") => who.clone(),
        sql if sql.contains("ended") => ended.clone(),
        _ => Reply::Empty,
    };
    Arc::new(Server::start(script).await)
}

#[tokio::test]
async fn a_session_is_written_down_before_its_first_read() {
    let named = |id: &str| Reply::Row("session", id.into());
    let refused = || Reply::Refuse("42501");
    for (with_server, who, written, asked) in [
        (named("1"), Reply::LoseConnection, "1", 1),
        (named("2"), Reply::LoseConnection, "unnamed", 1),
        (refused(), named("1"), "1", 2),
        (refused(), refused(), "unnamed", 2),
    ] {
        let server = server_that_answers(with_server, who, Reply::Empty).await;
        let connector = loopback(server.port);
        let journal = Journal::of(&server);
        connector.journal_sessions(journal.clone());
        let mut reader = ReadSession::new(connector, CollectionBudget::default());
        reader.query("SELECT rows", 1).await.unwrap();
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        // The settings come first, so that the session can say which limit they gave it.
        let expected = [("opening".to_owned(), 0), (written.to_owned(), asked + 1)];
        assert_eq!(*journal.written.lock().unwrap(), expected);
        assert_eq!(*journal.limited.lock().unwrap(), Some(written != "unnamed"));
        let sent = server.log();
        assert_eq!(sent.len(), asked + 2, "the settings, who and the read");
        assert!(sent.iter().all(|sql| sql.contains(culprit_pgwire::rows::TAG)), "{sent:?}");
    }
}

#[tokio::test]
async fn an_engine_adds_a_setting_of_its_own_to_the_setup_without_another_question() {
    for (engine, own) in [(YUGABYTE, 1), (POSTGRES, 0)] {
        let logins = AtomicU32::new(0);
        // Each session has the number that its own login got. With the number of another one it wouldn't be written down.
        let script = move |sql: &str| match sql.contains("who") {
            true => Reply::Row("session", (logins.fetch_add(1, Ordering::Relaxed) + 1).to_string()),
            false => Reply::Empty,
        };
        let server = Arc::new(Server::start(script).await);
        let connector = loopback_of(engine, server.port);
        let journal = Journal::of(&server);
        connector.journal_sessions(journal.clone());
        let mut reader = ReadSession::new(connector.clone(), CollectionBudget::default());
        reader.query("SELECT rows", 1).await.unwrap();
        assert_eq!(reader.queries(), SESSION_SETUP_QUERIES + 1, "the setup and the read");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        let telemetry = server.log();
        assert_eq!(telemetry.len(), 3);
        connector.connect_settled(INTERACTIVE).await.unwrap().close(()).await.unwrap();
        for sent in [&telemetry[..], &server.log()[telemetry.len()..]] {
            assert!(sent[0].contains("SET statement_timeout") && sent[1].contains("who"), "{sent:?}");
            assert_eq!(sent[0].matches("; SELECT own\n/* culprit */").count(), own, "{sent:?}");
            assert!(sent[1..].iter().all(|sql| !sql.contains("SELECT own")), "{sent:?}");
        }
        assert_eq!(*journal.limited.lock().unwrap(), Some(true), "an interactive session names its limit too");
    }
}

#[tokio::test]
async fn a_slow_disk_under_the_record_costs_the_read_none_of_its_time() {
    let server = server(Reply::Row("session", "1".into()), Reply::Empty).await;
    let connector = loopback(server.port);
    connector.journal_sessions(SlowRecord::taking(Duration::from_millis(2_500)));
    let budget = CollectionBudget { total_timeout_ms: 2_000, statement_timeout_ms: 1_900, ..Default::default() };
    let mut reader = ReadSession::new(connector, budget);
    // The collector also saves that a read may be running, and nothing is asked until then.
    tokio::time::sleep(Duration::from_millis(2_100)).await;
    reader.query("SELECT rows", 1).await.unwrap();
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn an_interactive_session_that_cannot_be_set_up_or_named_runs_nothing() {
    for (setup, who, sent) in [
        (Reply::Refuse("42501"), Reply::Empty, 1),
        (Reply::LoseConnection, Reply::Empty, 1),
        (Reply::Empty, Reply::LoseConnection, 2),
    ] {
        let script = move |sql: &str| if sql.contains("who") { who.clone() } else { setup.clone() };
        let server = Arc::new(Server::start(script).await);
        let connector = loopback(server.port);
        let journal = Journal::of(&server);
        connector.journal_sessions(journal.clone());
        assert!(connector.connect_settled(INTERACTIVE).await.is_err());
        assert_eq!(server.log().len(), sent, "{:?}", server.log());
        assert_eq!(*journal.limited.lock().unwrap(), None, "nobody could write it down");
    }
}

#[tokio::test]
async fn a_caller_that_leaves_while_the_session_names_itself_leaves_an_unconfirmed_statement() {
    let server = server(Reply::RunUntilStopped, Reply::Empty).await;
    let connector = loopback(server.port);
    connector.journal_sessions(Journal::of(&server));
    let mut reader = ReadSession::new(connector, CollectionBudget::default());
    let read = tokio::time::timeout(std::time::Duration::from_millis(200), reader.query("SELECT rows", 1)).await;
    assert!(read.is_err() && server.log().iter().any(|sql| sql.contains("who")));
    assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
}

#[tokio::test]
async fn a_server_that_refuses_to_name_itself_is_asked_only_once() {
    let named = || Reply::Row("session", "1".into());
    for (with_server, who, asked) in [
        (Reply::Refuse("42501"), named(), [2, 1, 1]),
        (Reply::Refuse("42883"), named(), [2, 1, 1]),
        (Reply::Refuse("42501"), Reply::Refuse("42501"), [2, 0, 0]),
        // This one says nothing about the next time.
        (Reply::Refuse("53200"), named(), [2, 2, 2]),
        (named(), named(), [1, 1, 1]),
    ] {
        let server = server_that_answers(with_server.clone(), who.clone(), Reply::Empty).await;
        let connector = loopback(server.port);
        connector.journal_sessions(Journal::of(&server));
        let mut seen = Vec::new();
        for _ in 0..2 {
            let before = server.log().len();
            let mut reader = ReadSession::new(connector.clone(), CollectionBudget::default());
            reader.query("SELECT rows", 1).await.unwrap();
            assert_eq!(reader.close().await, SourceShutdown::Quiescent);
            seen.push(server.log()[before..].iter().filter(|sql| sql.contains("who")).count());
        }
        // The question about a lost read uses a connection of its own.
        let before = server.log().len();
        connector.check_lost_read(&RecordedSessions::default()).await;
        seen.push(server.log()[before..].iter().filter(|sql| sql.contains("who")).count());
        assert_eq!(seen, asked, "{with_server:?} {who:?}");
    }
}

#[tokio::test]
async fn nobody_asks_who_a_session_is_without_an_operation_to_write_it_down_for() {
    let server = server(Reply::LoseConnection, Reply::Empty).await;
    let mut reader = ReadSession::new(loopback(server.port), CollectionBudget::default());
    reader.query("SELECT rows", 1).await.unwrap();
    assert_eq!(server.log().len(), 2, "the settings and the read");
}

#[tokio::test]
async fn a_question_has_a_connection_of_its_own_and_names_it_if_it_is_lost_too() {
    let row = culprit_pgwire::rows::Row::from_fields([("session".into(), Some("1".into()))]);
    let mut own = RecordedSessions::default();
    own.add((loopback(1).policy().lost_read.session)(&row, Some(1)));
    let quiet = |end| ReadCheck { end, lost: RecordedSessions::default() };
    for (ended, expected) in [
        (Reply::Empty, quiet(ReadEnd::Ended)),
        (Reply::Row("session", "7".into()), quiet(ReadEnd::Running)),
        (Reply::Refuse("42501"), ReadCheck::unknown(EndUnknown::Hidden)),
        (Reply::Refuse("53200"), ReadCheck::unknown(EndUnknown::NoAnswer)),
        (Reply::LoseConnection, ReadCheck { end: ReadEnd::Unknown(EndUnknown::NoAnswer), lost: own }),
    ] {
        let server = server(Reply::Row("session", "1".into()), ended.clone()).await;
        let connector = loopback(server.port);
        assert_eq!(connector.check_lost_read(&RecordedSessions::default()).await, expected, "{ended:?}");
    }
    let server = server(Reply::LoseConnection, Reply::Empty).await;
    let check = loopback(server.port).check_lost_read(&RecordedSessions::default()).await;
    assert_eq!(check.end, ReadEnd::Unknown(EndUnknown::NoAnswer));
    assert_eq!((check.lost.opening, check.lost.known.len(), check.lost.unnamed), (1, 0, false));
}
