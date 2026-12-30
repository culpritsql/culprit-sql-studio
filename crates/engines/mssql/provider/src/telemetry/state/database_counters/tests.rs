use super::super::*;
use crate::instance::test_support::{epoch, metadata};
use crate::read::{ReadResult, ReadSession};
use crate::resources::test_support::{FakeRead, replace, with_native_role};
use crate::telemetry::frozen::tests::{Scripted, scripted};
use crate::value::{Rec, Val};
use culprit_mssql_knowledge::local_point::{LocalPoint, LocalPointSample};
use culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row;
use culprit_mssql_knowledge::resources::reads::performance::database::fixture::{authority, frames};
use std::sync::atomic::Ordering;

fn budget() -> CollectionBudget {
    CollectionBudget::default()
}
fn capture(io: FakeRead, caller: &CollectionBudget) -> Scripted<LocalPoint> {
    scripted(
        "mssql.database-performance-counters",
        io,
        LocalPoint::DatabasePerformanceCounters,
        &CollectionSubject::Database,
        caller,
        None,
    )
    .unwrap()
}
pub(in crate::telemetry) fn replies() -> Vec<ReadResult<Vec<Rec>>> {
    vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(3))])]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:00Z")]),
        Ok(vec![super::super::tests::clock(true, "2020-01-01T06:00:00Z")]),
        Ok(vec![instance_pressure_row()]),
        Ok(frames()),
        Ok(vec![super::super::tests::clock(true, "2020-01-01T06:00:01Z")]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:02Z")]),
    ]
}
fn source(rows: Vec<ReadResult<Vec<Rec>>>, budget: &CollectionBudget) -> Scripted<LocalPoint> {
    capture(FakeRead::new(rows).with_generation(1), budget)
}
#[tokio::test]
async fn original_database_counter_state_uses_one_family_full_native_header_and_exact_final_owner() {
    let mut source = capture(FakeRead::new(replies()).with_generation(1), &budget());
    let frame = source.observe().await.unwrap();
    assert_eq!(frame.context.database_writable, Some(true));
    assert!(frame.context.target.database().unwrap().incarnation.is_none());
    assert!(frame.context.has_qualified_local_owner());
    assert_eq!(frame.coverage.state, SourceState::Collected);
    assert!(frame.coverage.complete_scope);
    let Some(LocalPointSample::DatabasePerformanceCounters(read)) = &frame.sample else {
        panic!("database performance counter sample");
    };
    assert_eq!(read.sample.counters.len(), 3);
    let SourcePartition::InstanceLocal { epoch: Some(epoch), .. } = &frame.context.partition else { panic!() };
    assert_eq!(&read.sample.key().unwrap(), epoch);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 11);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.trace.closed.load(Ordering::SeqCst), 1);
    assert_eq!(
        source.trace.calls.lock().unwrap().iter().filter(|call| call.sql.contains("AS catalog_matches")).count(),
        1
    );
}
#[tokio::test]
async fn partial_or_denied_point_retains_original_database_header_without_fabricated_zeroes() {
    for denied in [false, true] {
        let mut rows = replies();
        rows[6] = if denied {
            Ok(vec![replace(&frames()[0], &[("catalog_visible", Val::Int(0))])])
        } else {
            Ok(frames().into_iter().take(2).collect())
        };
        let mut source = source(rows, &budget());
        let frame = source.observe().await.unwrap();
        assert_eq!(frame.coverage.state, if denied { SourceState::Unavailable } else { SourceState::Partial });
        assert!(!frame.coverage.complete_scope);
        assert!(frame.context.is_valid());
        assert_eq!(frame.sample.is_some(), !denied);
        assert!(source.verify().await.unwrap());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn middle_frame_database_or_role_cannot_borrow_matching_before_and_final_authority() {
    for (field, value) in [
        ("selected_database_id", Val::Int(8)),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("database_guid", Val::Text("other".into())),
    ] {
        let mut rows = replies();
        let mut frame = frames();
        frame[1] = replace(&frame[1], &[(field, value)]);
        rows[6] = Ok(frame);
        let mut source = source(rows, &budget());
        assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), CollectionStop::SourceChanged);
        assert_eq!(source.query_count(), 7);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn final_database_process_role_or_socket_change_refuses_original_completion() {
    for change in ["database", "process", "role", "connection", "clock"] {
        let mut rows = replies();
        match change {
            "database" => {
                rows[10] = Ok(vec![replace(
                    &authority("2020-01-01T06:00:02Z"),
                    &[("database_guid", Val::Text("other".into()))],
                )])
            }
            "process" => rows[9] = Ok(vec![epoch(101)]),
            "role" => {
                rows[10] = Ok(vec![replace(
                    &authority("2020-01-01T06:00:02Z"),
                    &[("updateability", Val::Text("READ_ONLY".into()))],
                )])
            }
            "clock" => rows[10] = Ok(vec![authority("2019-01-01T00:00:00Z")]),
            _ => {}
        }
        let mut io = FakeRead::new(rows).with_generation(1);
        if change == "connection" {
            io = io.change_generation_at(9);
        }
        let mut source = capture(io, &budget());
        source.observe().await.unwrap();
        assert!(!matches!(source.verify().await, Ok(true)), "{change}");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn cancellation_timeout_or_pressure_never_dispatches_or_finishes_a_new_original_point() {
    for stop in [
        CollectionStop::Cancelled,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::TimedOut,
        CollectionStop::Pressure,
    ] {
        let mut rows = replies();
        rows[6] = Err(ReadError::Stopped(stop));
        let mut io = FakeRead::new(rows).with_generation(1);
        let expected = if stop == CollectionStop::CancellationUnconfirmed {
            SourceShutdown::Unconfirmed
        } else {
            SourceShutdown::Quiescent
        };
        io.shutdown = expected;
        let mut source = capture(io, &budget());
        assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), stop);
        assert_eq!(source.query_count(), 7);
        assert!(source.verify().await.is_err());
        assert_eq!(source.close().await, expected);
        assert_eq!(source.trace.closed.load(Ordering::SeqCst), 1);
    }
}
#[tokio::test]
async fn a_readable_member_answers_with_its_own_counters() {
    let mut source = source(with_native_role(replies(), Some("READ_ONLY")), &budget());
    let frame = source.observe().await.unwrap();
    assert_eq!(frame.coverage.state, SourceState::Collected);
    assert_eq!(frame.context.database_writable, Some(false));
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 11);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn unsupported_platform_or_unknown_owner_refuses_before_counter_dispatch() {
    for (field, value) in [("updateability", Val::Null), ("database_guid", Val::Null)] {
        let mut rows = replies();
        rows[3] = Ok(vec![replace(&authority("2020-01-01T06:00:00Z"), &[(field, value)])]);
        let mut source = source(rows, &budget());
        assert!(source.observe().await.is_err());
        assert_eq!(source.query_count(), 4);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    for (edition, major, asked) in [(3, 10, 2), (8, 16, 4)] {
        let mut rows = replies();
        rows[0] = Ok(vec![Rec::of(&[("edition", Val::Int(edition))])]);
        rows[1] =
            Ok(vec![replace(&metadata(), &[("edition", Val::Int(edition)), ("major", Val::Text(major.to_string()))])]);
        rows[3] = Ok(vec![replace(
            &authority("2020-01-01T06:00:00Z"),
            &[("edition", Val::Int(edition)), ("major", Val::Int(major))],
        )]);
        let mut source = source(rows, &budget());
        assert!(source.observe().await.is_err());
        assert_eq!(source.query_count(), asked);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn every_maintained_release_reads_the_counters_of_its_database() {
    for major in [14, 15, 16, 17] {
        let mut rows = replies();
        for index in [1, 8] {
            rows[index] = Ok(vec![replace(&metadata(), &[("major", Val::Text(major.to_string()))])]);
        }
        for (index, at) in [(3, "2020-01-01T06:00:00Z"), (10, "2020-01-01T06:00:02Z")] {
            rows[index] = Ok(vec![replace(&authority(at), &[("major", Val::Int(major))])]);
        }
        let mut source = source(rows, &budget());
        let frame = source.observe().await.unwrap();
        assert_eq!((frame.coverage.state, frame.sample.is_some()), (SourceState::Collected, true), "{major}");
        assert!(source.verify().await.unwrap(), "{major}");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn a_small_query_cap_cannot_skip_final_native_database_verification() {
    let mut budget = budget();
    budget.max_queries = 10 + ReadSession::SESSION_SETUP_QUERIES;
    let mut source = source(replies(), &budget);
    source.observe().await.unwrap();
    assert_eq!(CollectionStop::from_error(&source.verify().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), 10);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn cancelled_point_acquisition_cannot_reuse_the_previous_database_clock() {
    let mut script = replies();
    let closing_owner = script.len() - 3;
    script.insert(closing_owner, Err(ReadError::Stopped(CollectionStop::Cancelled)));
    let mut capture = source(script, &budget());
    capture.observe().await.unwrap();
    let error = capture.observe().await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
    let attempts = capture.query_count();
    assert!(capture.verify().await.is_err());
    assert_eq!(capture.query_count(), attempts);
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
}
