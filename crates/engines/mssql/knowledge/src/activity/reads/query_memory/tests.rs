use super::*;
use crate::activity::reads::held::{
    census,
    fixture::{FakeRead, baseline_reader, census_row, replace},
};
use crate::activity::reads::{held::ActivityReader, session_context::RESERVED_PAGES};
use crate::row::Val;
use crate::session::{ReadError, ReadResult, scripted::refusal};
use culprit_model::ErrorCode;
use culprit_protocol::activity::ActivitySession as _;

/// When the poll of the fixtures looked, and when its requests started.
const AT: &str = "2020-01-01T08:00:00.0000000";
const STARTED: &str = "2020-01-01T07:58:00.3066667";
/// When a query of such a request asked for its memory.
const ASKED: &str = "2020-01-01T07:59:00";
const LARGE: &str = "0";
const SMALL: &str = "1";

/// A request with so many pages of memory for its queries. Without any it waits for some.
fn asks(session: i64, pages: i64) -> NativeRow {
    let wait = if pages == 0 { Val::Text("RESOURCE_SEMAPHORE".into()) } else { Val::Null };
    let alone = [("wait_type", wait), ("blocking_session_id", Val::Int(0)), ("blocker_generation", Val::Null)];
    let row = replace(&census_row(session, Some(0), "Running"), &alone);
    replace(&row, &[(RESERVED_PAGES, Val::Int(pages))])
}

fn queue(semaphore: &str) -> NativeIdentity {
    admission_resource(Some("2".into()), Some(semaphore.into())).unwrap()
}

/// What the late question says of one query.
fn grant(session: i64, semaphore: &str, kibibytes: u64, asked_at: &str) -> String {
    format!("{session},0,2,{semaphore},{kibibytes},{asked_at};")
}

fn answer(entries: &str) -> ReadResult<Vec<NativeRow>> {
    Ok(vec![fixture::answer(entries)])
}

/// What a poll of these requests found before its last question.
async fn polled(rows: Vec<NativeRow>) -> (Vec<ActivityRecord>, Reservations) {
    let mut reader = baseline_reader(rows);
    super::super::held::database_context::initial(&mut reader).await.unwrap();
    let baseline = reader.observe_census_baseline().await.unwrap();
    (baseline.frame.records, baseline.reservations)
}

/// The queues and the bytes of a session.
fn memory_of(records: &[ActivityRecord], session: i64) -> Vec<(Option<NativeIdentity>, u64)> {
    let of = |record: &&ActivityRecord| record.facts.key.session.id == session.to_string();
    let context = &records.iter().find(of).unwrap().facts.session_context;
    let memory = context.query_memory().expect("a server that says it");
    memory.iter().map(|query| (query.queue.clone(), query.reserved_bytes.get())).collect()
}

fn unlisted(gap: Option<QueryMemoryGap>) -> UnlistedQueryMemory {
    match gap {
        Some(QueryMemoryGap::Unlisted(unlisted)) => unlisted,
        other => panic!("{other:?}"),
    }
}

/// A poll whose last question gets this reply.
fn reader_with(rows: Vec<NativeRow>, last: ReadResult<Vec<NativeRow>>) -> ActivityReader<FakeRead> {
    let mut reader = baseline_reader(rows);
    reader.session_mut().replies.push_back(last);
    reader
}

#[tokio::test]
async fn a_poll_asks_for_the_queues_only_if_somebody_waits_for_memory() {
    let mut reader = baseline_reader(vec![asks(42, 900), asks(43, 5)]);
    let frame = census::capture(&mut reader, None).await.unwrap();
    assert_eq!((reader.query_count(), frame.snapshot.coverage.query_memory), (4, None));
    let reserved: Vec<_> = frame.rows.iter().map(|row| row.session_context.reserved_memory()).collect();
    assert_eq!(reserved, [Some(Counter::new(900 * PAGE_BYTES)), Some(Counter::new(5 * PAGE_BYTES))]);

    let entries = grant(42, LARGE, 0, ASKED) + &grant(43, LARGE, 40, ASKED);
    let mut reader = reader_with(vec![asks(42, 0), asks(43, 5)], answer(&entries));
    let frame = census::capture(&mut reader, None).await.unwrap();
    let calls = &reader.session().calls;
    assert_eq!((calls.len(), calls[4].sql.as_str()), (5, query().as_str()), "after everything else");
    assert!(calls[..4].iter().all(|call| !call.sql.contains("dm_exec_query_memory_grants")));
    let queues: Vec<_> = frame.rows.iter().map(|row| row.session_context.query_memory().unwrap()[0].clone()).collect();
    let in_large = |bytes| QueryMemory { queue: Some(queue(LARGE)), reserved_bytes: Counter::new(bytes) };
    assert_eq!(queues, [in_large(0), in_large(5 * PAGE_BYTES)]);
    // This poll is one of Azure SQL Database, which shows a login only its own database.
    let gap = unlisted(frame.snapshot.coverage.query_memory);
    assert_eq!((gap.counted.len(), gap.at_least, gap.others_are_hidden), (0, false, true));
}

/// Another query can have asked in the time between the two questions, and a number is used again.
#[tokio::test]
async fn only_what_the_poll_saw_gets_a_queue() {
    let sessions = [asks(42, 0), asks(43, 5), asks(44, 6), asks(45, 7), asks(46, 8), asks(47, 9)];
    let (mut shown, seen) = polled(sessions.into()).await;
    let entries = [
        grant(42, LARGE, 0, ASKED),
        grant(43, LARGE, 40, STARTED),
        grant(44, SMALL, 48, AT),
        grant(45, LARGE, 56, "2020-01-01T08:00:00.0033333"),
        grant(46, LARGE, 64, "2020-01-01T07:58:00.3033333"),
    ];
    let gap = give_queues(&mut shown, seen, answer(&entries.concat()).map_err(ReadError::into_error), false).unwrap();
    assert_eq!(memory_of(&shown, 42), [(Some(queue(LARGE)), 0)]);
    assert_eq!(memory_of(&shown, 43), [(Some(queue(LARGE)), 5 * PAGE_BYTES)]);
    assert_eq!(memory_of(&shown, 44), [(Some(queue(SMALL)), 6 * PAGE_BYTES)]);
    for (session, pages) in [(45, 7), (46, 8), (47, 9)] {
        assert_eq!(memory_of(&shown, session), [(None, pages * PAGE_BYTES)], "{session}");
    }
    let gap = unlisted(gap);
    assert!(gap.at_least && gap.counted.is_empty() && !gap.others_are_hidden, "some had it in a queue nobody knows");
}

/// A query can run another one, and each has its own memory.
#[tokio::test]
async fn a_request_with_two_queues_keeps_what_each_query_had() {
    let (mut shown, seen) = polled(vec![asks(42, 0), asks(43, 5)]).await;
    let entries = [grant(42, LARGE, 0, ASKED), grant(43, LARGE, 32, ASKED), grant(43, SMALL, 8, ASKED)].concat();
    let gap = give_queues(&mut shown, seen, answer(&entries).map_err(ReadError::into_error), false).unwrap();
    assert_eq!(gap, None, "everybody is listed");
    assert_eq!(memory_of(&shown, 43), [(Some(queue(LARGE)), 32 * KIBIBYTE), (Some(queue(SMALL)), 8 * KIBIBYTE)]);
}

/// The poll keeps its answer in each of these cases.
#[tokio::test]
async fn without_an_answer_only_the_queues_are_unknown() {
    let entries = grant(42, LARGE, 0, ASKED);
    let stopped = |stop| QueryMemoryGap::Unread(UnreadAnswer::Stopped(stop));
    let refused = SourceRefusal::missing_right(rights::INSTANCE_STATE);
    let refused = QueryMemoryGap::Unread(UnreadAnswer::Refused(Box::new(refused)));
    let error = |code| Err(refusal(code, 300));
    let too_many = entries.repeat(MOST_ENTRIES + 1);
    let of = |stop| Err(ReadError::Stopped(stop));
    let cases = [
        (error(ErrorCode::PermissionDenied), false, refused),
        // No right on the database is known to bring it.
        (error(ErrorCode::PermissionDenied), true, stopped(CollectionStop::SourceUnavailable)),
        (error(ErrorCode::QueryFailed), false, stopped(CollectionStop::SourceUnavailable)),
        (of(CollectionStop::TimedOut), false, stopped(CollectionStop::TimedOut)),
        (of(CollectionStop::Pressure), false, stopped(CollectionStop::Pressure)),
        (of(CollectionStop::ByteLimit), false, stopped(CollectionStop::ByteLimit)),
        (Ok(vec![]), false, stopped(CollectionStop::InvalidPage)),
        (answer("42,0,2;"), false, stopped(CollectionStop::InvalidPage)),
        (answer(&entries.replace("2,0", "2,some")), false, stopped(CollectionStop::InvalidPage)),
        (answer(&too_many), false, stopped(CollectionStop::RowLimit)),
    ];
    for (reply, of_azure_database, expected) in cases {
        let (mut shown, seen) = polled(vec![asks(42, 0), asks(43, 5)]).await;
        let gap = give_queues(&mut shown, seen, reply.map_err(ReadError::into_error), of_azure_database).unwrap();
        assert_eq!(gap, Some(expected));
        assert_eq!((memory_of(&shown, 42), memory_of(&shown, 43)), (vec![(None, 0)], vec![(None, 5 * PAGE_BYTES)]));
    }
    let mut reader = reader_with(vec![asks(42, 0), asks(43, 5)], error(ErrorCode::PermissionDenied));
    assert_eq!(census::capture(&mut reader, None).await.unwrap().rows.len(), 2);
}

#[tokio::test]
async fn a_cancelled_or_lost_poll_ends_with_its_last_question_too() {
    for lost in [ReadError::Stopped(CollectionStop::Cancelled), refusal(ErrorCode::ConnectionFailed, 0)] {
        let mut reader = reader_with(vec![asks(42, 0), asks(43, 5)], Err(lost));
        assert!(census::capture(&mut reader, None).await.is_err());
    }
}

/// The poll has room for a few, and the server's list has everybody.
#[tokio::test]
async fn those_without_a_row_are_counted_if_they_had_memory_of_the_same_queue() {
    let numbered = |session: SessionNumber, bytes, semaphore| {
        let memory = QueryMemory { queue: Some(queue(semaphore)), reserved_bytes: Counter::new(bytes) };
        ((session, 0), STARTED.to_owned(), vec![memory])
    };
    let (shown, _) = polled(vec![asks(42, 0), asks(43, 5)]).await;
    let everybody = |has_more| {
        let had = [(42, 0, LARGE), (43, 5, LARGE), (50, 700, LARGE), (51, 300, LARGE), (52, 0, LARGE), (53, 9, SMALL)];
        Reservations::at(AT, had.map(|(session, bytes, queue)| numbered(session, bytes, queue)), has_more)
    };
    let gap = everybody(false).unlisted(&shown, false);
    assert_eq!(
        gap.counted,
        UnlistedReservations::of(&queue(LARGE), [700, 300].map(Counter::new)).into_iter().collect::<Vec<_>>()
    );
    assert!(!gap.at_least && everybody(true).unlisted(&shown, false).at_least);
    let nobody_waits = everybody(false).unlisted(&shown[1..], false);
    assert!(nobody_waits.counted.is_empty(), "only a queue in which somebody waits matters");
}
