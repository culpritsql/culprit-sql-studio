//! What a refused statement costs the session that sent it, on a scripted SQL Server socket.
use super::*;
use crate::{
    interactive_tests::{column, message, row},
    scripted_tds::{DONE, STOPPED, login, rejection, reply},
};
use culprit_model::error::DatabaseCode;
use culprit_protocol::{NativeReadContext, SourceShutdown};
use culprit_read::{NativeProfileApproval, NativeProfileGuard};
use std::sync::atomic::{AtomicU32, Ordering};

const DENIED: u32 = 300;

struct Approved;
impl NativeProfileApproval for Approved {
    fn approval_is_active(&self) -> bool {
        true
    }
    fn matches_native_context(&self, _: &NativeReadContext) -> bool {
        true
    }
}

fn answer(rows: usize) -> Vec<u8> {
    [column("id"), row("7").repeat(rows), DONE.to_vec()].concat()
}

/// Answers each statement with the next reply on one connection, and confirms a stop unless told to stay silent.
async fn session(replies: Vec<Vec<u8>>, confirms: bool) -> (ReadSession, NativeProfileGuard, Arc<AtomicU32>) {
    const ATTENTION: u8 = 0x06;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let stops = Arc::new(AtomicU32::new(0));
    let asked = stops.clone();
    tokio::spawn(async move {
        let mut client = login(&listener).await;
        reply(&mut client, &DONE).await;
        message(&mut client).await.expect("the session's own limits");
        reply(&mut client, &DONE).await;
        let mut replies = replies.into_iter();
        while let Some((kind, _)) = message(&mut client).await {
            if kind != ATTENTION {
                reply(&mut client, &replies.next().expect("one statement too many")).await;
                continue;
            }
            asked.fetch_add(1, Ordering::SeqCst);
            if confirms {
                reply(&mut client, &STOPPED).await;
            }
        }
    });
    let mut config = tiberius::Config::new();
    config.host("127.0.0.1");
    config.port(port);
    config.authentication(tiberius::AuthMethod::sql_server("fixture", "fixture"));
    config.encryption(tiberius::EncryptionLevel::NotSupported);
    let profile = NativeProfileGuard::new(Arc::new(Approved));
    let pool = Arc::new(Pool::new(config, None));
    let reader = ReadSession::collection_with_profile(pool, CollectionBudget::default(), Some(profile.clone()));
    (reader.unwrap(), profile, stops)
}

async fn read(reader: &mut ReadSession, limit: usize) -> ReadResult<usize> {
    reader.query("SELECT id FROM scripted_source", vec![], limit).await.map(|rows| rows.len())
}

#[tokio::test]
async fn a_refused_statement_leaves_the_connection_for_the_next_one() {
    let replies = vec![answer(1), rejection(DENIED, "scripted refusal"), answer(1)];
    let (mut reader, profile, stops) = session(replies, true).await;
    assert_eq!(read(&mut reader, 1).await.unwrap(), 1);
    let ReadError::Source(refused) = read(&mut reader, 1).await.unwrap_err() else { panic!("the server's own answer") };
    assert_eq!(refused.code, ErrorCode::PermissionDenied);
    assert_eq!(refused.diagnostic().unwrap().native_code(), Some(DatabaseCode::Number(DENIED)));
    assert_eq!(stops.load(Ordering::SeqCst), 1, "only its confirmation proves that nothing runs any more");
    assert_eq!(SqlServerSession::connection_generation(&reader), Some(1));
    profile.check_connection(Some(1)).unwrap();
    assert_eq!(read(&mut reader, 1).await.unwrap(), 1, "the same connection serves the next statement");
    let work = reader.source_metrics().unwrap().client;
    assert_eq!(work.templates.iter().map(|template| template.failures).sum::<u32>(), 1);
    assert!(!work.has_unconfirmed_work());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_refusal_without_a_confirmed_stop_blocks_the_source() {
    let (mut reader, _, stops) = session(vec![rejection(DENIED, "scripted refusal")], false).await;
    for _ in 0..2 {
        let refused = read(&mut reader, 1).await.unwrap_err();
        assert!(matches!(refused, ReadError::Stopped(CollectionStop::CancellationUnconfirmed)), "{refused:?}");
    }
    assert_eq!(stops.load(Ordering::SeqCst), 1);
    assert_eq!(SqlServerSession::connection_generation(&reader), None);
    assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
}

/// Culprit's own limit isn't an answer from the server, so the connection goes. What follows names that limit.
#[tokio::test]
async fn a_session_that_ended_keeps_saying_why() {
    let (mut reader, profile, _) = session(vec![answer(2)], true).await;
    for _ in 0..2 {
        let stopped = read(&mut reader, 1).await.unwrap_err().into_error();
        assert_eq!(CollectionStop::from_error(&stopped), CollectionStop::RowLimit);
    }
    assert_eq!(SqlServerSession::connection_generation(&reader), None);
    let ended = profile.check_connection(None).unwrap_err();
    assert_eq!(CollectionStop::from_error(&ended), CollectionStop::RowLimit);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
