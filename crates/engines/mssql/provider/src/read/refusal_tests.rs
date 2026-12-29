//! What a refused statement costs the session that sent it, on a scripted SQL Server socket.
use super::*;
use crate::{
    interactive_tests::{column, message, part, row},
    scripted_tds::{DONE, STOPPED, login, rejection, reply},
};
use culprit_model::error::DatabaseCode;
use culprit_protocol::{NativeReadContext, SourceShutdown};
use culprit_read::{NativeProfileApproval, NativeProfileGuard};
use std::sync::atomic::{AtomicU32, Ordering};
use tokio::{net::TcpStream, sync::Notify};

const DENIED: u32 = 300;
const LOCK_TIMEOUT: u32 = 1222;
/// How long the server takes to confirm a stop.
pub(super) const AT_ONCE: Option<Duration> = Some(Duration::ZERO);
pub(super) const NEVER: Option<Duration> = None;

struct Approved;
impl NativeProfileApproval for Approved {
    fn approval_is_active(&self) -> bool {
        true
    }
    fn matches_native_context(&self, _: &NativeReadContext) -> bool {
        true
    }
}

pub(super) fn answer(rows: usize) -> Vec<u8> {
    [column("id"), row("7").repeat(rows), DONE.to_vec()].concat()
}

/// What the server sends for one statement.
pub(super) enum Reply {
    Whole(Vec<u8>),
    /// The whole answer, and then the connection closes.
    WholeThenClosed(Vec<u8>),
    /// The connection closes before the answer has ended.
    CutOff(Vec<u8>),
    /// The statement runs on.
    Never,
    /// The statement runs on after a part of its answer.
    Unfinished(Vec<u8>),
    /// The answer goes on in a second packet and ends only when the test says so.
    Held {
        first: Vec<u8>,
        second: Vec<u8>,
        sent: Arc<Notify>,
        end: Arc<Notify>,
    },
}

/// What the server was asked besides the statements.
#[derive(Default)]
pub(super) struct Asked {
    pub(super) logins: AtomicU32,
    pub(super) stops: AtomicU32,
}

/// Answers each statement with the next reply, and confirms a stop after this time.
pub(super) async fn session(
    replies: Vec<Reply>,
    confirms: Option<Duration>,
) -> (ReadSession, NativeProfileGuard, Arc<Asked>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = Arc::new(Asked::default());
    let asked = server.clone();
    tokio::spawn(async move {
        let mut replies = replies.into_iter();
        loop {
            let mut client = login(&listener).await;
            asked.logins.fetch_add(1, Ordering::SeqCst);
            reply(&mut client, &DONE).await;
            message(&mut client).await.expect("the session's own limits");
            reply(&mut client, &DONE).await;
            serve(client, &mut replies, confirms, &asked.stops).await;
        }
    });
    let mut config = tiberius::Config::new();
    config.host("127.0.0.1");
    config.port(port);
    config.authentication(tiberius::AuthMethod::sql_server("fixture", "fixture"));
    config.encryption(tiberius::EncryptionLevel::NotSupported);
    let (reader, profile) = reader(Arc::new(Pool::new(config, None)));
    (reader, profile, server)
}

async fn serve(
    mut client: TcpStream,
    replies: &mut std::vec::IntoIter<Reply>,
    confirms: Option<Duration>,
    stops: &AtomicU32,
) {
    const ATTENTION: u8 = 0x06;
    while let Some((kind, _)) = message(&mut client).await {
        if kind == ATTENTION {
            stops.fetch_add(1, Ordering::SeqCst);
            if let Some(delay) = confirms {
                tokio::time::sleep(delay).await;
                reply(&mut client, &STOPPED).await;
            }
            continue;
        }
        match replies.next().expect("one statement too many") {
            Reply::Whole(answer) => reply(&mut client, &answer).await,
            Reply::WholeThenClosed(answer) => return reply(&mut client, &answer).await,
            Reply::CutOff(answer) => return part(&mut client, &answer).await,
            Reply::Never => {}
            Reply::Unfinished(answer) => part(&mut client, &answer).await,
            Reply::Held { first, second, sent, end } => {
                for packet in [first, second].iter().filter(|packet| !packet.is_empty()) {
                    part(&mut client, packet).await;
                }
                sent.notify_one();
                end.notified().await;
                reply(&mut client, &DONE).await;
            }
        }
    }
}

/// Another reader of the same source, with a profile of its own.
pub(super) fn reader(pool: Arc<Pool>) -> (ReadSession, NativeProfileGuard) {
    reader_within(pool, CollectionBudget::default())
}

pub(super) fn reader_within(pool: Arc<Pool>, budget: CollectionBudget) -> (ReadSession, NativeProfileGuard) {
    let profile = NativeProfileGuard::new(Arc::new(Approved));
    let reader = ReadSession::collection_with_profile(pool, budget, Some(profile.clone()));
    (reader.unwrap(), profile)
}

fn refused(code: u32) -> Vec<u8> {
    rejection(code, "scripted refusal")
}

/// The refusal without its last token.
fn unfinished(code: u32) -> Vec<u8> {
    let mut answer = refused(code);
    answer.truncate(answer.len() - DONE.len());
    answer
}

fn number(error: &ReadError) -> Option<DatabaseCode> {
    let ReadError::Source(error) = error else { return None };
    error.diagnostic()?.native_code()
}

pub(super) async fn read(reader: &mut ReadSession, limit: usize) -> ReadResult<usize> {
    reader.query("SELECT id FROM scripted_source", vec![], limit).await.map(|rows| rows.len())
}

#[tokio::test]
async fn a_refused_statement_leaves_the_connection_for_the_next_one() {
    for (code, meaning) in [(DENIED, ErrorCode::PermissionDenied), (LOCK_TIMEOUT, ErrorCode::Timeout)] {
        refuse_the_second_of_three(code, meaning).await;
    }
}

async fn refuse_the_second_of_three(code: u32, meaning: ErrorCode) {
    let replies = vec![Reply::Whole(answer(1)), Reply::Whole(refused(code)), Reply::Whole(answer(1))];
    let (mut reader, profile, server) = session(replies, AT_ONCE).await;
    assert_eq!(read(&mut reader, 1).await.unwrap(), 1);
    let refusal = read(&mut reader, 1).await.unwrap_err();
    assert_eq!(number(&refusal), Some(DatabaseCode::Number(code)), "{refusal:?}");
    assert_eq!(refusal.into_error().code, meaning);
    assert_eq!(server.stops.load(Ordering::SeqCst), 1, "only its confirmation proves that nothing runs any more");
    assert_eq!(SqlServerSession::connection_generation(&reader), Some(1));
    profile.check_connection(Some(1)).unwrap();
    assert_eq!(read(&mut reader, 1).await.unwrap(), 1, "the same connection serves the next statement");
    let work = reader.source_metrics().unwrap().client;
    assert_eq!(work.templates.iter().map(|template| template.failures).sum::<u32>(), 1);
    assert!(!work.has_unconfirmed_work());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// The complete answer has already proved that the statement ended, so a missing confirmation blocks nothing.
#[tokio::test]
async fn a_refusal_without_a_confirmed_stop_costs_only_its_connection() {
    let cases =
        [(DENIED, false), (LOCK_TIMEOUT, false), (40197, true), (40613, true)].map(|(code, closed)| async move {
            let first = if closed { Reply::WholeThenClosed(refused(code)) } else { Reply::Whole(refused(code)) };
            let (mut reader, profile, _) = session(vec![first, Reply::Whole(answer(1))], NEVER).await;
            let error = read(&mut reader, 1).await.unwrap_err();
            assert_eq!(number(&error), Some(DatabaseCode::Number(code)), "{error:?}");
            assert_eq!(SqlServerSession::connection_generation(&reader), None);
            let ended = profile.check_connection(None).unwrap_err();
            assert_eq!(ended.diagnostic().unwrap().native_code(), Some(DatabaseCode::Number(code)));
            assert!(!reader.source_metrics().unwrap().client.has_unconfirmed_work());
            let pool = reader.pool.clone();
            assert_eq!(reader.close().await, SourceShutdown::Quiescent);
            let (mut next, _) = self::reader(pool);
            assert_eq!(read(&mut next, 1).await.unwrap(), 1, "{code}: the source serves the next reader");
            assert_eq!(next.close().await, SourceShutdown::Quiescent);
        });
    futures_util::future::join_all(cases).await;
}

#[tokio::test]
async fn an_answer_that_never_ended_blocks_the_source() {
    for rows in [0, 1] {
        let lost = [column("id"), row("7").repeat(rows), unfinished(40613)].concat();
        let (mut reader, _, _) = session(vec![Reply::CutOff(lost)], AT_ONCE).await;
        for _ in 0..2 {
            let error = read(&mut reader, 5).await.unwrap_err().into_error();
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
        }
        assert_eq!(SqlServerSession::connection_generation(&reader), None);
        assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
    }
}

#[tokio::test]
async fn an_unconfirmed_stop_says_what_went_wrong_first() {
    use culprit_model::error::{DatabaseFailure, FailureClass};
    let cases =
        [(Reply::CutOff(unfinished(40613)), DatabaseFailure::Unavailable), (Reply::Never, DatabaseFailure::Timeout)];
    for (reply, kind) in cases {
        let (mut reader, _, _) = session(vec![reply], NEVER).await;
        reader.budget.statement_timeout_ms = 200;
        let first = read(&mut reader, 1).await.map_err(ReadError::into_error);
        let error = reader.finish(first).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
        assert_eq!(error.diagnostic().unwrap().class, Some(FailureClass::Database { kind, code: None }));
    }
}

/// The driver must hold an error back until the server has said everything. Every rule above depends on it.
#[tokio::test]
async fn an_error_ends_the_read_only_with_the_last_packet() {
    for second in [unfinished(208), [column("id"), row("7")].concat()] {
        let (sent, end) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let held = Reply::Held { first: unfinished(DENIED), second, sent: sent.clone(), end: end.clone() };
        let (mut reader, _, _) = session(vec![held], AT_ONCE).await;
        {
            let read = read(&mut reader, 5);
            tokio::pin!(read);
            tokio::select! {
                early = &mut read => panic!("the server is still answering: {early:?}"),
                () = async { sent.notified().await; tokio::time::sleep(Duration::from_millis(100)).await } => {}
            }
            end.notify_one();
            let error = read.await.unwrap_err();
            assert_eq!(number(&error), Some(DatabaseCode::Number(DENIED)), "{error:?}");
        }
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

/// Culprit's own limit isn't an answer from the server, so the connection goes. What follows names that limit.
#[tokio::test]
async fn a_session_that_ended_keeps_saying_why() {
    let (mut reader, profile, _) = session(vec![Reply::Whole(answer(2))], AT_ONCE).await;
    for _ in 0..2 {
        let stopped = read(&mut reader, 1).await.unwrap_err().into_error();
        assert_eq!(CollectionStop::from_error(&stopped), CollectionStop::RowLimit);
    }
    assert_eq!(SqlServerSession::connection_generation(&reader), None);
    let ended = profile.check_connection(None).unwrap_err();
    assert_eq!(CollectionStop::from_error(&ended), CollectionStop::RowLimit);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// A busy server can take seconds to confirm a stop. That costs the connection, and the source stays open.
#[tokio::test]
async fn a_slow_confirmation_keeps_the_source_open() {
    let (mut reader, _, _) = session(vec![Reply::Never, Reply::Whole(answer(1))], Some(Duration::from_secs(3))).await;
    reader.budget.statement_timeout_ms = 200;
    let error = read(&mut reader, 1).await.unwrap_err().into_error();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
    let pool = reader.pool.clone();
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let (mut next, _) = self::reader(pool);
    assert_eq!(read(&mut next, 1).await.unwrap(), 1);
    assert_eq!(next.close().await, SourceShutdown::Quiescent);
}
