//! The questions about a lost read, and the order in which a session is written down, on a scripted SQL Server socket.
use super::*;
use crate::{
    interactive_tests::part,
    scripted_tds::{DONE, login, reply},
};
use culprit_mssql_knowledge::lost_read::SessionIdentity;
use culprit_protocol::lost_read::{RecordedSession, SessionJournal, StatementKind};
use std::sync::{
    Mutex,
    atomic::{AtomicI64, Ordering},
};
use tokio::{io::AsyncReadExt, net::TcpStream};

/// The type, the status of its first packet and the body of one request.
async fn request(client: &mut TcpStream) -> Option<(u8, u8, Vec<u8>)> {
    let (mut body, mut first) = (Vec::new(), None);
    loop {
        let mut header = [0; 8];
        client.read_exact(&mut header).await.ok()?;
        first.get_or_insert(header[1]);
        let offset = body.len();
        body.resize(offset + usize::from(u16::from_be_bytes([header[2], header[3]])) - header.len(), 0);
        client.read_exact(&mut body[offset..]).await.ok()?;
        if header[1] & 1 != 0 {
            return Some((header[0], first?, body));
        }
    }
}

fn contains(body: &[u8], text: &str) -> bool {
    let text = text.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
    body.windows(text.len()).any(|window| window == text)
}

/// One value of a scripted result.
#[derive(Clone, Copy)]
enum Cell<'a> {
    Null,
    Int(i64),
    Bit(bool),
    Text(&'a str),
}

/// A result with this many equal rows, without the token that ends it. A NULL column is text.
fn table(columns: &[(&str, Cell<'_>)], rows: usize) -> Vec<u8> {
    let wide = |text: &str| text.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
    let mut tokens = vec![0x81, columns.len() as u8, 0];
    let mut row = vec![0xd1];
    for (name, cell) in columns {
        tokens.extend([0, 0, 0, 0, 1, 0]); // User type, then the flag for a nullable column.
        match cell {
            Cell::Int(value) => {
                tokens.extend([0x26, 8]);
                row.push(8);
                row.extend(value.to_le_bytes());
            }
            Cell::Bit(value) => {
                tokens.extend([0x68, 1]);
                row.extend([1, u8::from(*value)]);
            }
            Cell::Null | Cell::Text(_) => {
                tokens.extend([0xe7, 0x40, 0x1f, 0, 0, 0, 0, 0]);
                match cell {
                    Cell::Text(text) => {
                        let text = wide(text);
                        row.extend(u16::try_from(text.len()).unwrap().to_le_bytes());
                        row.extend(text);
                    }
                    _ => row.extend([0xff, 0xff]),
                }
            }
        }
        tokens.push(name.len() as u8);
        tokens.extend(wide(name));
    }
    tokens.extend(row.repeat(rows));
    tokens
}

const HOME: &str = "91487244-730d-4b83-8e49-d482241c7288";

fn login_time(id: i64) -> String {
    format!("2030-01-02T03:04:{id}.000")
}

fn identity(id: i64) -> Vec<u8> {
    let time = login_time(id);
    let null = || Cell::Null;
    table(
        &[
            ("session_id", Cell::Int(id)),
            ("login_time", Cell::Text(&time)),
            ("server_name", Cell::Text("fixture")),
            ("single_instance", Cell::Bit(false)),
            ("database_name", Cell::Text("app")),
            ("replica_id", Cell::Text(HOME)),
            ("database_access", Cell::Text("READ_WRITE")),
            ("local_process_id", null()),
            ("local_started_ticks", null()),
            ("local_now_ticks", null()),
            ("local_started_without_offset", null()),
            ("local_epoch_visible", Cell::Bit(false)),
        ],
        1,
    )
}

/// The first session of the server is 51, and each later one counts on.
struct Server {
    sessions: AtomicI64,
    events: Mutex<Vec<String>>,
    /// The lost session as the server shows it: active or sleeping. Nothing when it's gone.
    lost: Mutex<Option<bool>>,
    /// The connection closes in the middle of the answer.
    cuts: bool,
}

impl Server {
    fn note(&self, event: impl Into<String>) {
        self.events.lock().unwrap().push(event.into());
    }
    fn events(&self) -> Vec<String> {
        std::mem::take(&mut self.events.lock().unwrap())
    }
}

async fn server(lost: Option<bool>, cuts: bool) -> (Arc<Server>, Arc<Pool>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server =
        Arc::new(Server { sessions: AtomicI64::new(51), events: Mutex::default(), lost: Mutex::new(lost), cuts });
    let shared = server.clone();
    tokio::spawn(async move {
        loop {
            let mut client = login(&listener).await;
            let id = shared.sessions.fetch_add(1, Ordering::SeqCst);
            shared.note(format!("login {id}"));
            reply(&mut client, &DONE).await;
            tokio::spawn(serve(client, id, shared.clone()));
        }
    });
    let mut config = tiberius::Config::new();
    config.host("127.0.0.1");
    config.port(port);
    config.authentication(tiberius::AuthMethod::sql_server("fixture", "fixture"));
    config.encryption(tiberius::EncryptionLevel::NotSupported);
    (server, Arc::new(Pool::new(config, None)))
}

async fn serve(mut client: TcpStream, id: i64, server: Arc<Server>) {
    const RESET: u8 = 0x08 | 0x10;
    while let Some((kind, status, body)) = request(&mut client).await {
        assert_eq!(status & RESET, 0, "a reset gives the session another login time, so nobody would find it again");
        if contains(&body, "@@SPID") && contains(&body, "SET LOCK_TIMEOUT") {
            reply(&mut client, &[identity(id), DONE.to_vec()].concat()).await;
            continue;
        }
        server.note(format!("read on {id}"));
        if !contains(&body, "sys.dm_exec_sessions") {
            reply(&mut client, &DONE).await;
            continue;
        }
        assert_eq!(kind, 0x03, "the sessions are parameters");
        assert!(contains(&body, &login_time(id - 1)), "the control session is asked for");
        let mut rows = Vec::new();
        let mut show = |session: i64, active: bool| {
            let time = login_time(session);
            let row = [
                ("session_id", Cell::Int(session)),
                ("login_time", Cell::Text(&time)),
                ("active", Cell::Bit(active)),
                ("asked", Cell::Bit(true)),
            ];
            rows.extend(if rows.is_empty() { table(&row, 1) } else { table(&row, 1)[table(&row, 0).len()..].to_vec() });
        };
        show(id - 1, false);
        if let Some(active) = *server.lost.lock().unwrap() {
            show(LOST, active);
        }
        if server.cuts {
            return part(&mut client, &rows).await;
        }
        reply(&mut client, &[rows, DONE.to_vec()].concat()).await;
    }
}

/// Lost before this server's first session.
const LOST: i64 = 40;

async fn lost() -> RecordedSessions {
    let (server, pool) = server(None, false).await;
    server.sessions.store(LOST, Ordering::SeqCst);
    let mut sessions = RecordedSessions::default();
    sessions.add(pool.connect_for_statistics().await.unwrap().identity().and_then(SessionIdentity::record));
    assert!(!sessions.unnamed);
    sessions
}

#[tokio::test]
async fn a_server_is_asked_over_two_connections_that_are_only_for_the_question() {
    for (shown, end) in [(Some(true), ReadEnd::Running), (Some(false), ReadEnd::Ended), (None, ReadEnd::Ended)] {
        let (server, pool) = server(shown, false).await;
        let answer = check(pool.clone(), &lost().await).await;
        assert_eq!(answer, ReadCheck { end, lost: RecordedSessions::default() });
        assert_eq!(server.events(), ["login 51", "login 52", "read on 52"]);
    }
}

#[tokio::test]
async fn a_question_that_is_lost_itself_leaves_its_own_sessions_to_ask_about() {
    let (_server, pool) = server(None, true).await;
    let answer = check(pool, &lost().await).await;
    assert_eq!(answer.end, ReadEnd::Unknown(EndUnknown::NoAnswer));
    assert_eq!((answer.lost.known.len(), answer.lost.opening, answer.lost.unnamed), (2, 0, false));
}

#[tokio::test]
async fn a_read_whose_sessions_nobody_wrote_down_is_no_question() {
    let (server, pool) = server(None, false).await;
    let answer = check(pool, &RecordedSessions::unnamed()).await;
    assert_eq!(answer, ReadCheck::unknown(EndUnknown::Unnamed));
    assert!(server.events().is_empty());
}

struct Journal {
    server: Arc<Server>,
    named: Mutex<Vec<RecordedSession>>,
    refuses: bool,
}
#[async_trait::async_trait]
impl SessionJournal for Journal {
    async fn opening(&self) -> culprit_model::Result<()> {
        self.server.note("opening");
        Ok(())
    }
    async fn opened(&self, session: Option<RecordedSession>) -> culprit_model::Result<()> {
        self.server.note("opened");
        self.named.lock().unwrap().extend(session);
        if self.refuses { Err(culprit_protocol::CollectionStop::StorageFailed.error()) } else { Ok(()) }
    }
    async fn sending(&self, _: &RecordedSession, _: StatementKind) -> culprit_model::Result<()> {
        unreachable!("SQL Server confirms no limit, so nobody asks which statements one would end")
    }
    fn login_failed(&self) {
        unreachable!("this provider reports no failed login")
    }
    fn names(&self, session: &RecordedSession) -> bool {
        self.named.lock().unwrap().contains(session)
    }
    fn waited(&self) -> Duration {
        Duration::ZERO
    }
}

#[tokio::test]
async fn a_session_is_written_down_before_its_first_read() {
    let (server, pool) = server(None, false).await;
    let journal = |named: Vec<RecordedSession>, refuses| {
        let journal = Journal { server: server.clone(), named: Mutex::new(named), refuses };
        pool.journal_sessions(Arc::new(journal));
    };
    let read = || async {
        let mut reader = ReadSession::new(pool.clone(), CollectionBudget::default());
        let result = reader.query("SELECT 1", vec![], 1).await.map_err(ReadError::into_error);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        result.map(|_| ())
    };
    journal(vec![], false);
    read().await.unwrap();
    assert_eq!(server.events(), ["opening", "login 51", "opened", "read on 51"]);
    read().await.unwrap();
    assert_eq!(server.events(), ["read on 51"], "the record names this session already");

    // The next operation's record names the open session, so it needs no second write.
    let idle = pool.idle_sessions();
    assert_eq!(idle.len(), 1);
    journal(idle, false);
    read().await.unwrap();
    assert_eq!(server.events(), ["read on 51"]);
    // This one doesn't, so it can't read on it.
    journal(vec![], false);
    read().await.unwrap();
    assert_eq!(server.events(), ["opening", "login 52", "opened", "read on 52"]);
    // What can't be saved can't be read on.
    journal(vec![], true);
    assert!(read().await.is_err());
    assert_eq!(server.events(), ["opening", "login 53", "opened"]);
    assert_eq!(pool.source_shutdown(), SourceShutdown::Quiescent, "nothing runs on the refused session");
}

#[tokio::test]
async fn a_slow_disk_under_the_record_costs_the_read_none_of_its_time() {
    let (server, pool) = server(None, false).await;
    pool.journal_sessions(culprit_read::slow_record::SlowRecord::taking(Duration::from_millis(2_500)));
    let budget = CollectionBudget { total_timeout_ms: 2_000, statement_timeout_ms: 1_900, ..Default::default() };
    let mut reader = ReadSession::new(pool.clone(), budget.clone());
    reader.query("SELECT 1", vec![], 1).await.map_err(ReadError::into_error).unwrap();
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(server.events(), ["login 51", "read on 51"]);
    // The collector also saves that a read may be running, and nothing was asked until then.
    let mut reader = ReadSession::new(pool, budget);
    tokio::time::sleep(Duration::from_millis(2_100)).await;
    reader.query("SELECT 1", vec![], 1).await.map_err(ReadError::into_error).unwrap();
    assert_eq!(server.events(), ["read on 51"]);
    // From the first request on the time counts.
    tokio::time::sleep(Duration::from_millis(2_100)).await;
    let late = reader.query("SELECT 1", vec![], 1).await.map_err(ReadError::into_error).unwrap_err();
    assert_eq!(culprit_protocol::CollectionStop::from_error(&late), culprit_protocol::CollectionStop::TimedOut);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert!(server.events().is_empty());
}
