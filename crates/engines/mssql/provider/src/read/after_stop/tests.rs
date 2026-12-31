//! What a question can still ask after a time limit, on a scripted SQL Server socket.
use super::super::refusal_tests::{AT_ONCE, Asked, NEVER, Reply, answer, read, reader, reader_within, session};
use super::super::{ReadSession, SqlServerSession, TimeLimit};
use super::AfterStop;
use crate::scripted_tds::DONE;
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use culprit_read::NativeProfileGuard;
use std::sync::{Arc, atomic::Ordering};

/// SQL Server's answer to the question for open transactions, as the whole number that it is.
fn open_transactions(count: i32) -> Reply {
    let name: Vec<u8> = "open_transactions".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut tokens = vec![0x81, 1, 0, 0, 0, 0, 0, 0, 0, 0x38, 17];
    tokens.extend(name);
    tokens.push(0xd1);
    tokens.extend(count.to_le_bytes());
    tokens.extend(DONE);
    Reply::Whole(tokens)
}

/// A question whose statements have a fifth of a second each.
async fn question(
    replies: Vec<Reply>,
    confirms: Option<std::time::Duration>,
) -> (ReadSession, NativeProfileGuard, Arc<Asked>) {
    let (mut reader, profile, server) = session(replies, confirms).await;
    reader.budget.statement_timeout_ms = 200;
    (reader, profile, server)
}

async fn is_too_late(reader: &mut ReadSession) {
    let error = read(reader, 1).await.unwrap_err().into_error();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
}

/// The final check of a question asks whether it still has the session that it started on.
fn still_proves_its_session(reader: &ReadSession, profile: &NativeProfileGuard) {
    assert_eq!(SqlServerSession::connection_generation(reader), Some(1));
    profile.check_connection(SqlServerSession::connection_generation(reader)).unwrap();
}

#[tokio::test]
async fn a_statement_that_is_too_slow_costs_only_its_own_answer() {
    let replies = vec![
        Reply::Whole(answer(1)),
        Reply::Never,
        open_transactions(0),
        Reply::Whole(answer(1)),
        Reply::Whole(answer(1)),
    ];
    let (mut reader, profile, server) = question(replies, AT_ONCE).await;
    assert_eq!(read(&mut reader, 1).await.unwrap(), 1);
    is_too_late(&mut reader).await;
    still_proves_its_session(&reader, &profile);
    assert_eq!(read(&mut reader, 1).await.unwrap(), 1, "the question goes on");
    assert_eq!((reader.after_stop, reader.queries()), (AfterStop::GoesOn, 4), "the check of the session counts too");
    still_proves_its_session(&reader, &profile);

    let pool = reader.pool.clone();
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let (mut next, _) = self::reader(pool);
    assert_eq!(read(&mut next, 1).await.unwrap(), 1);
    assert_eq!(server.logins.load(Ordering::SeqCst), 2, "no other question gets a session with a stopped statement");
}

#[tokio::test]
async fn a_server_that_is_too_slow_twice_is_not_asked_a_third_time() {
    let (mut reader, profile, server) = question(vec![Reply::Never, open_transactions(0), Reply::Never], AT_ONCE).await;
    for _ in 0..4 {
        is_too_late(&mut reader).await;
    }
    assert_eq!((reader.after_stop, reader.queries()), (AfterStop::Ended, 3));
    assert_eq!(server.stops.load(Ordering::SeqCst), 2);
    still_proves_its_session(&reader, &profile);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// A stream follows the same rule. What the statement before it took doesn't shorten its own time.
#[tokio::test]
async fn a_stream_may_follow_a_statement_that_was_too_slow() {
    let sql = "SELECT id FROM scripted_source";
    let replies = vec![Reply::Never, open_transactions(0), Reply::Whole(answer(2))];
    let (mut reader, profile, _) = question(replies, AT_ONCE).await;
    is_too_late(&mut reader).await;
    reader.begin_stream(sql, vec![], 2).await.unwrap();
    assert_eq!(reader.next_limit, TimeLimit::Statement, "and not what is left of the whole question");
    let mut rows = 0;
    loop {
        let batch = reader.next_batch().await.unwrap();
        rows += batch.rows.len();
        if batch.complete {
            break;
        }
    }
    assert_eq!((rows, reader.after_stop, reader.queries()), (2, AfterStop::GoesOn, 3));
    still_proves_its_session(&reader, &profile);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);

    let (mut reader, _, _) = question(vec![Reply::Never, open_transactions(1)], AT_ONCE).await;
    is_too_late(&mut reader).await;
    let error = reader.begin_stream(sql, vec![], 2).await.unwrap_err().into_error();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
    assert_eq!((reader.after_stop, reader.queries()), (AfterStop::Ended, 2), "it never began");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// The check of the session is a statement like every other one, and it can be too slow itself.
#[tokio::test]
async fn nothing_is_asked_on_a_session_that_is_not_proven_clean() {
    for check in [Reply::Never, open_transactions(1)] {
        let (mut reader, profile, _) = question(vec![Reply::Never, check], AT_ONCE).await;
        for _ in 0..3 {
            is_too_late(&mut reader).await;
        }
        assert_eq!((reader.after_stop, reader.queries()), (AfterStop::Ended, 2));
        still_proves_its_session(&reader, &profile);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_question_without_time_keeps_its_session_and_asks_nothing_more() {
    let (first, _, _) = session(vec![Reply::Never], AT_ONCE).await;
    let budget = CollectionBudget { statement_timeout_ms: 400, total_timeout_ms: 400, ..Default::default() };
    let (mut reader, profile) = reader_within(first.pool.clone(), budget);
    for _ in 0..2 {
        is_too_late(&mut reader).await;
    }
    assert_eq!((reader.after_stop, reader.queries()), (AfterStop::Ended, 1));
    assert_eq!(reader.end().limit, Some(TimeLimit::Capture));
    still_proves_its_session(&reader, &profile);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_question_ends_if_nobody_confirms_the_stop() {
    let (mut reader, profile, _) = question(vec![Reply::Never], NEVER).await;
    for _ in 0..2 {
        let error = read(&mut reader, 1).await.unwrap_err().into_error();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    }
    assert_eq!((reader.after_stop, reader.queries()), (AfterStop::Nothing, 1));
    assert_eq!(SqlServerSession::connection_generation(&reader), None);
    assert!(profile.check_connection(None).is_err());
    assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
}
