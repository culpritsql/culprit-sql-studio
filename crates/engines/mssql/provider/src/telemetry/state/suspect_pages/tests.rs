use super::super::*;
use crate::instance::test_support::{epoch, metadata};
use crate::operations::native;
use crate::read::ReadResult;
use crate::resources::test_support::{FakeRead, replace};
use crate::telemetry::frozen::tests::{Scripted, scripted};
use crate::value::{Rec, Val};
use culprit_mssql_knowledge::local_point::{LocalPoint, LocalPointSample};
use culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row;
use std::sync::atomic::Ordering;

fn budget() -> CollectionBudget {
    CollectionBudget::default()
}
fn capture(io: FakeRead, caller: &CollectionBudget) -> Scripted<LocalPoint> {
    scripted("mssql.suspect-pages", io, LocalPoint::SuspectPages, &CollectionSubject::Database, caller, None).unwrap()
}
pub(in crate::telemetry) fn replies() -> Vec<ReadResult<Vec<Rec>>> {
    vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(3))])]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![culprit_mssql_knowledge::backup_history::fixture::local(3, "2020-01-01T06:00:00Z")]),
        Ok(vec![super::super::tests::clock(true, "2020-01-01T06:00:00Z")]),
        Ok(vec![instance_pressure_row()]),
        Ok(vec![replace(
            &culprit_mssql_knowledge::operations::reads::suspect_pages::fixture::row(0, 3),
            &[("database_name", Val::Text("shop".into()))],
        )]),
        Ok(vec![super::super::tests::clock(true, "2020-01-01T06:00:01Z")]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![culprit_mssql_knowledge::backup_history::fixture::local(3, "2020-01-01T06:00:02Z")]),
    ]
}
fn source(rows: Vec<ReadResult<Vec<Rec>>>) -> Scripted<LocalPoint> {
    capture(FakeRead::new(rows).with_generation(1), &budget())
}
#[tokio::test]
async fn selected_history_uses_existing_one_native_aggregate_and_original_final_owner() {
    let mut source = capture(FakeRead::new(replies()).with_generation(1), &budget());
    let frame = source.observe().await.unwrap();
    assert!(frame.context.has_qualified_local_owner());
    assert_eq!(frame.context.database_writable, Some(true));
    assert_eq!(frame.coverage.state, SourceState::Collected);
    let Some(LocalPointSample::SuspectPages(point)) = &frame.sample else {
        panic!("suspect page sample");
    };
    assert_eq!((point.row.active_rows.get(), point.row.retained_rows.get()), (0, 3));
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 11);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.trace.closed.load(Ordering::SeqCst), 1);
    assert_eq!(
        source
            .trace
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| call.sql.contains("FROM msdb.dbo.suspect_pages"))
            .count(),
        1
    );
}
#[tokio::test]
async fn original_denial_is_separate_from_empty_and_never_adds_a_fallback_dispatch() {
    let mut rows = replies();
    rows[6] = Ok(vec![replace(
        &culprit_mssql_knowledge::operations::reads::suspect_pages::fixture::row(0, 0),
        &[("native_error", Val::Int(229))],
    )]);
    let mut source = source(rows);
    let frame = source.observe().await.unwrap();
    assert_eq!(frame.coverage.state, SourceState::Unavailable);
    assert_eq!(frame.coverage.error_code, Some(ErrorCode::PermissionDenied));
    assert!(frame.sample.is_none());
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 11);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn suspect_pages_native_scan_and_selected_capture_agree_on_positive_zero_and_denial() {
    for (native_error, active, total) in [(0, 2, 4), (0, 0, 0), (229, 0, 0)] {
        let batch = replace(
            &culprit_mssql_knowledge::operations::reads::suspect_pages::fixture::row(active, total),
            &[("database_name", Val::Text("shop".into())), ("native_error", Val::Int(native_error))],
        );
        let mut rows = replies();
        rows[6] = Ok(vec![batch.clone()]);
        let mut session = source(rows);
        let frame = session.observe().await.unwrap();
        assert!(session.verify().await.unwrap());
        assert_eq!(session.close().await, SourceShutdown::Quiescent);

        let mut scan_io = FakeRead::new(vec![Ok(vec![batch])]);
        let scan_result = native::read(&mut scan_io, native::Kind::SuspectPages, 1).await;
        if native_error == 0 {
            let native::Facts::SuspectPages(expected) = scan_result.unwrap() else { panic!() };
            let Some(LocalPointSample::SuspectPages(actual)) = frame.sample else { panic!() };
            assert_eq!(actual, expected);
            assert_eq!(frame.coverage.state, SourceState::Collected);
        } else {
            assert_eq!(scan_result.err().unwrap().code, ErrorCode::PermissionDenied);
            assert!(frame.sample.is_none());
            assert_eq!(frame.coverage.state, SourceState::Unavailable);
            assert_eq!(frame.coverage.error_code, Some(ErrorCode::PermissionDenied));
        }
    }
}

#[tokio::test]
async fn point_id_role_native_clock_socket_or_final_database_change_refuses_original_capture() {
    for change in ["id", "role", "clock", "socket", "final-generation"] {
        let mut rows = replies();
        if change == "final-generation" {
            rows[10] = Ok(vec![replace(
                &culprit_mssql_knowledge::backup_history::fixture::local(3, "2020-01-01T06:00:02Z"),
                &[("database_guid", Val::Text(culprit_mssql_knowledge::backup_history::fixture::PHYSICAL.into()))],
            )]);
        } else if change != "socket" {
            let (name, value) = match change {
                "id" => ("native_database_id", Val::Int(8)),
                "role" => ("updateability", Val::Text("READ_ONLY".into())),
                _ => ("observed_at", Val::Text("2019-01-01T00:00:00Z".into())),
            };
            let point = replace(
                &culprit_mssql_knowledge::operations::reads::suspect_pages::fixture::row(0, 3),
                &[("database_name", Val::Text("shop".into())), (name, value)],
            );
            rows[6] = Ok(vec![point]);
        }
        let mut io = FakeRead::new(rows).with_generation(1);
        if change == "socket" {
            io = io.change_generation_at(7);
        }
        let mut source = capture(io, &budget());
        if change == "final-generation" {
            let frame = source.observe().await.unwrap_or_else(|error| {
                panic!("{change}: original observation must precede the later change: {:?}", error.code)
            });
            assert!(matches!(frame.sample, Some(LocalPointSample::SuspectPages(_))));
            let confirmed = source.verify().await.unwrap_or_else(|error| {
                panic!("{change}: this native recheck succeeds and reports a changed owner: {:?}", error.code)
            });
            assert!(!confirmed, "{change}: changed database generation must refuse completion");
            assert_eq!(source.query_count(), 11, "{change}: the same original owner must perform the final recheck");
        } else {
            let Err(error) = source.observe().await else {
                panic!("{change}: changed point owner must fence observation")
            };
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{change}");
            assert!(source.verify().await.is_err(), "{change}: a fenced source cannot verify");
            assert_eq!(source.query_count(), 7, "{change}: refusal must not dispatch a later clock or recheck");
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent, "{change}: the original reader must settle");
        assert_eq!(source.trace.closed.load(Ordering::SeqCst), 1, "{change}: the same source must close exactly once");
    }
}
