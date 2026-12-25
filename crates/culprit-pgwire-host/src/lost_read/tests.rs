use crate::{NativeRead, QueryRead, ReadSession, connect::loopback};
use culprit_model::Result;
use culprit_pgwire::scripted_server::{Reply, Server};
use culprit_protocol::{
    CollectionBudget, SourceShutdown,
    lost_read::{EndUnknown, ReadCheck, ReadEnd, RecordedSession, RecordedSessions, SessionJournal},
};
use std::sync::{Arc, Mutex};

/// What was written down, and how many statements the server had by then.
struct Journal {
    server: Arc<Server>,
    written: Mutex<Vec<(String, usize)>>,
}

impl Journal {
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
        self.write(session.map_or("unnamed".into(), |session| session.as_str().to_owned()));
        Ok(())
    }
    fn names(&self, _: &RecordedSession) -> bool {
        unreachable!("no session is used by two operations")
    }
}

async fn server(who: Reply, ended: Reply) -> Arc<Server> {
    let script = move |sql: &str| match sql {
        sql if sql.contains("who") => who.clone(),
        sql if sql.contains("ended") => ended.clone(),
        _ => Reply::Empty,
    };
    Arc::new(Server::start(script).await)
}

#[tokio::test]
async fn a_session_is_written_down_before_its_first_read() {
    let named = |id: &str| Reply::Row("session", id.into());
    for (who, written) in [(named("1"), "1"), (named("2"), "unnamed"), (Reply::Refuse("42501"), "unnamed")] {
        let server = server(who, Reply::Empty).await;
        let connector = loopback(server.port);
        let journal = Arc::new(Journal { server: server.clone(), written: Mutex::default() });
        connector.journal_sessions(journal.clone());
        let mut reader = ReadSession::new(connector, CollectionBudget::default());
        reader.query("SELECT rows", 1).await.unwrap();
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        let expected = [("opening".to_owned(), 0), (written.to_owned(), 1)];
        assert_eq!(*journal.written.lock().unwrap(), expected);
        let sent = server.log();
        assert_eq!(sent.len(), 3, "who, the settings and the read");
        assert!(sent.iter().all(|sql| sql.contains(culprit_pgwire::rows::TAG)), "{sent:?}");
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
    let name = RecordedSession::new("1".into());
    let mut own = RecordedSessions::default();
    own.add(name);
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
