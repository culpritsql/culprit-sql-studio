use super::{
    fixture::{platform, row},
    *,
};
use crate::{
    memory_failures::{
        MAX_MEMORY_FAILURE_JSON_UTF16, MAX_MEMORY_FAILURE_OBSERVATIONS, MemoryFailureJsonQualification, NATIVE_OBJECT,
    },
    row::{NativeRow, Val, replace},
    session::scripted::FakeRead,
    subject::Identity,
};

const EVENT_TIME: &str = "event_time";
const CAUSE: &str = "oom_cause";
const CAUSE_DESCRIPTION: &str = "oom_cause_desc";
const FACTOR: &str = "oom_factor";

#[tokio::test]
async fn supported_read_preserves_native_duplicates_signed_values_nulls_and_raw_json() {
    for edition in [5, 8] {
        let mut reader = FakeRead::new(vec![Ok(vec![platform(edition)]), Ok(vec![row(), row()])]);
        let KeptEvents { events: facts, unread } = read(&mut reader, 10).await.unwrap().unwrap();
        assert_eq!(unread, None);
        assert_eq!(facts.iter().map(|row| row.position).collect::<Vec<_>>(), [0, 1]);
        assert_ne!(facts[0].key().unwrap(), facts[1].key().unwrap());
        let fact = &facts[0];
        assert_eq!(fact.allocation_potential_memory_mb, -50);
        assert_eq!(fact.available_physical_memory_mb, 0);
        assert_eq!(fact.initial_job_object_memory_limit_mb, None);
        assert_eq!(fact.current_job_object_memory_limit_mb, Some(1200));
        assert_eq!(fact.oom_resource_pools, None);
        assert_eq!(fact.top_resource_pools.as_ref().unwrap().raw, "null");
        assert_eq!(
            fact.possible_leaked_memory_clerks.as_ref().unwrap().qualification,
            MemoryFailureJsonQualification::Unparsed
        );
        assert!(fact.top_memory_clerks.as_ref().unwrap().raw.contains("9007199254740993"));
        assert_eq!(fact.event_time_without_offset, "2026-11-13T05:13:01.003");
        assert_eq!(reader.calls.len(), 2);
        assert_eq!(reader.calls[1].limit, 11);
        assert!(matches!(reader.calls[1].parameters.as_slice(), [SqlParameter::Integer(11)]));
        for forbidden in ["ORDER BY", "GROUP BY", "OPENJSON", "JOIN", "dm_os_ring_buffers", "dm_xe_"] {
            assert!(!reader.calls[1].sql.contains(forbidden));
        }
        assert!(reader.calls[1].sql.contains("/* culprit */") && reader.calls[1].sql.contains("MAXDOP 1"));
        assert_eq!(reader.closed, 0, "the borrowing reader cannot close its caller's native session");
    }
}

#[tokio::test]
async fn boxed_products_never_probe_the_unsupported_dmv_even_if_it_exists() {
    for edition in [2, 3, 4] {
        let mut reader = FakeRead::new(vec![Ok(vec![platform(edition)])]);
        assert!(read(&mut reader, 10).await.unwrap().is_none());
        assert_eq!(reader.calls.len(), 1);
        assert!(!reader.calls[0].sql.contains(NATIVE_OBJECT));
    }
    let mut reader = FakeRead::new(vec![Ok(vec![platform(99)])]);
    assert_eq!(read(&mut reader, 10).await.unwrap_err().code, ErrorCode::Unsupported);
    assert_eq!(reader.calls.len(), 1);
}

#[tokio::test]
async fn source_bounds_fail_explicitly_instead_of_dropping_or_merging_events() {
    let mut reader = FakeRead::new(vec![]);
    assert_eq!(CollectionStop::from_error(&read(&mut reader, 0).await.unwrap_err()), CollectionStop::RowLimit);
    assert!(reader.calls.is_empty());
    // Nobody knows which of them are the newest if the server doesn't give the times of all.
    let too_many = vec![row(); MAX_MEMORY_FAILURE_OBSERVATIONS + 1];
    let mut reader = FakeRead::new(vec![Ok(vec![platform(5)]), Ok(vec![row(), row()]), Ok(too_many)]);
    assert_eq!(CollectionStop::from_error(&read(&mut reader, 1).await.err().unwrap()), CollectionStop::RowLimit);
    assert_eq!(reader.calls.len(), 3);
    assert!(MssqlOutOfMemoryObservation::decode(&row(), MAX_MEMORY_FAILURE_OBSERVATIONS).is_err());
}

fn time(second: u32) -> String {
    format!("2026-11-13T05:13:{second:02}.003")
}
fn at(second: u32) -> NativeRow {
    replace(&row(), &[(EVENT_TIME, Val::Text(time(second)))])
}

/// The server lists them in no order, and it lacks the memory for a sort.
#[tokio::test]
async fn a_server_with_more_events_than_fit_gives_its_newest_ones_and_says_how_far_back_they_go() {
    let kept = [3, 1, 4, 2, 5].map(at);
    let answers = [vec![platform(5)], kept[..4].to_vec(), kept.to_vec(), [5, 3, 4].map(at).to_vec()];
    let mut reader = FakeRead::new(answers.map(Ok).into());
    let KeptEvents { events, unread } = read(&mut reader, 3).await.unwrap().unwrap();
    let times: Vec<_> = events.iter().map(|event| event.event_time_without_offset.clone()).collect();
    assert_eq!(times, [5, 3, 4].map(time));
    assert_eq!(unread, Some(UnreadLog::BeforeOnTheServersClock { time: time(3) }));
    let last = reader.calls.last().unwrap();
    let [SqlParameter::Integer(3), SqlParameter::Text(since), SqlParameter::Text(until)] = last.parameters.as_slice()
    else {
        panic!("{:?}", last.parameters)
    };
    assert_eq!([since, until], [&time(3), &time(5)], "a newer one is for the next read");
    for call in &reader.calls {
        assert!(!call.sql.contains("ORDER BY") && call.sql.contains("/* culprit */"), "{}", call.sql);
    }

    // It started again after the first answer.
    let answers = [vec![platform(5)], kept.to_vec(), vec![]];
    let KeptEvents { events, unread } = read(&mut FakeRead::new(answers.map(Ok).into()), 3).await.unwrap().unwrap();
    assert!(events.is_empty() && unread.is_none());
}

#[test]
fn events_of_the_same_time_stay_together_unless_there_are_too_many_of_them() {
    let newest_first = [5, 4, 3, 3, 1].map(time);
    for (limit, since) in [(1, 5), (2, 4), (3, 4), (4, 3), (5, 1), (9, 1)] {
        assert_eq!(oldest_that_fits(&newest_first, limit), time(since), "{limit}");
    }
    assert_eq!(oldest_that_fits(&[7, 7, 7].map(time), 2), time(7));
}

#[test]
fn native_field_failures_cannot_become_zero_or_clipped_json() {
    for (column, value) in [
        (CAUSE, Val::Int(256)),
        (FACTOR, Val::Null),
        ("process_memory_usage_mb", Val::Null),
        ("process_memory_usage_mb", Val::Int(i64::from(i32::MAX) + 1)),
        ("current_job_object_memory_limit_mb", Val::Float(1.0)),
        (EVENT_TIME, Val::Text("2026-11-13T05:13:01Z".into())),
        ("top_memory_clerks", Val::Text("x".repeat(MAX_MEMORY_FAILURE_JSON_UTF16 + 1))),
    ] {
        assert!(MssqlOutOfMemoryObservation::decode(&replace(&row(), &[(column, value)]), 0).is_err(), "{column}");
    }
    assert!(MssqlOutOfMemoryObservation::decode(&NativeRow::default(), 0).is_err());
    let future =
        replace(&row(), &[(CAUSE, Val::Int(255)), (CAUSE_DESCRIPTION, Val::Text("FUTURE_NATIVE_CAUSE".into()))]);
    assert_eq!(MssqlOutOfMemoryObservation::decode(&future, 0).unwrap().oom_cause, 255);
}

#[tokio::test]
async fn permission_cancellation_and_timeout_remain_original_failures_without_fallback() {
    for stop in [
        CollectionStop::TimedOut,
        CollectionStop::Cancelled,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::QueryLimit,
        CollectionStop::ByteLimit,
    ] {
        let mut reader = FakeRead::new(vec![Ok(vec![platform(5)]), Err(ReadError::Stopped(stop))]);
        assert_eq!(CollectionStop::from_error(&read(&mut reader, 10).await.unwrap_err()), stop);
        assert_eq!(reader.calls.len(), 2);
    }
    let mut reader = FakeRead::new(vec![
        Ok(vec![platform(8)]),
        Err(Error::new(ErrorCode::PermissionDenied, "native OOM view denied").into()),
    ]);
    let denied = read(&mut reader, 10).await.unwrap_err();
    assert_eq!(denied.code, ErrorCode::PermissionDenied);
    // In a pool a right on the database isn't enough for this view.
    assert!(denied.hint.unwrap().contains(
        "elastic pool, use the server or Microsoft Entra administrator, or ##MS_ServerPerformanceStateReader##"
    ));
    assert_eq!(reader.calls.len(), 2);
}

/// Only Azure SQL Database has pools, so a pool isn't asked for its product.
#[tokio::test]
async fn a_pool_shows_its_events_and_an_instance_says_first_whether_it_keeps_them() {
    use crate::resources::{pool::fixture::identity_row, reads::history::pool};
    let mut member = FakeRead::new(vec![Ok(vec![identity_row()]), Ok(vec![pool::fixture::process_start(true)])]);
    let of_pool = Identity::PoolServed(Box::new(pool::ServedPool::read(&mut member).await.unwrap()));
    let mut server = FakeRead::new(vec![
        Ok(vec![crate::instance::fixture::metadata()]),
        Ok(vec![crate::instance::fixture::epoch(100)]),
    ]);
    let of_instance = Identity::Instance(crate::instance::read(&mut server).await.unwrap().0);
    let budget = culprit_protocol::CollectionBudget::default();
    for (owner, product, events, queries) in
        [(&of_pool, None, Some(1), 1), (&of_instance, Some(8), Some(1), 2), (&of_instance, Some(3), None, 1)]
    {
        let replies = product.map(|edition| vec![platform(edition)]).into_iter().chain([vec![row()]]);
        let mut io = FakeRead::new(replies.map(Ok).collect());
        let found = MemoryFailures::rows(&mut io, &Asked::about(owner, &budget, 10)).await.unwrap();
        assert_eq!((found.map(|found| found.rows.len()), io.calls.len()), (events, queries), "{product:?}");
    }
}
