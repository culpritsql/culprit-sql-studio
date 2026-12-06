//! Native ownership and shutdown pins. The canonical archive and assessment assertions run in Workspace.
use super::super::super::compilation_fixture::{FIRST, LAST, RecordedStream, measured_authority, native};
use super::super::*;
use crate::LogicalRead::QueryCompilation;
use crate::read::session_work::SessionWork;
use culprit_model::ErrorCode;
use culprit_mssql_knowledge::resources::session_read::{NativeReadSettlement, NativeReadWorkIssue};
use culprit_read::NativePagedCapture;

type MeasurementReader = LogicalReader<RecordedStream>;

fn measurement_budget() -> CollectionBudget {
    CollectionBudget { page_rows: 1, max_snapshot_rows: 100_000, max_queries: 8, ..Default::default() }
}

fn measured(before: Rec, after: Rec, shutdown: SourceShutdown) -> MeasurementReader {
    measurement(native(before, after, shutdown), &measurement_budget())
}

fn measurement(native: StreamingRead, budget: &CollectionBudget) -> MeasurementReader {
    let io = RecordedStream { native, work: SessionWork::default() };
    LogicalReader::new(
        io,
        QueryCompilation,
        budget,
        None,
        "fixture.invalid".into(),
        1433,
        SnapshotPurpose::NativeCostMeasurement,
    )
}

#[tokio::test]
async fn a_changed_owner_or_uncertain_close_cannot_turn_measurement_into_settled_native_evidence() {
    for shutdown in [SourceShutdown::Quiescent, SourceShutdown::Unconfirmed] {
        let after = replace(&measured_authority(LAST, 17), &[("local_process_id", Val::Int(12))]);
        let mut reader = measured(measured_authority(FIRST, 10), after, shutdown);
        reader.describe().await.unwrap();
        reader.begin().await.unwrap();
        assert!(reader.next_batch().await.unwrap().complete);
        assert!(!reader.recheck().await.unwrap().unchanged);
        assert_eq!(reader.query_count(), 8);
        assert_eq!(reader.close().await, shutdown);
        let metrics = reader.read_metrics().unwrap();
        let work = metrics.session.as_ref().unwrap();
        assert_eq!(work.issue, Some(NativeReadWorkIssue::SourceChanged));
        assert_eq!(
            work.settlement,
            match shutdown {
                SourceShutdown::Quiescent => NativeReadSettlement::Quiescent,
                SourceShutdown::Unconfirmed => NativeReadSettlement::Unconfirmed,
            }
        );
    }
}

#[tokio::test]
async fn unsupported_native_profile_and_stricter_query_budget_dispatch_no_body_or_rescue() {
    let mut io = native(measured_authority(FIRST, 10), measured_authority(LAST, 17), SourceShutdown::Quiescent);
    io.native = FakeRead::new(vec![Ok(vec![Rec::of(&[("edition", Val::Int(3))])])]);
    let mut boxed = measurement(io, &measurement_budget());
    assert_eq!(boxed.describe().await.err().unwrap().code, ErrorCode::Unsupported);
    assert_eq!(boxed.query_count(), 1);
    assert_eq!(boxed.io.native.starts, 0);
    assert_eq!(boxed.close().await, SourceShutdown::Quiescent);

    let mut io = native(measured_authority(FIRST, 10), measured_authority(LAST, 17), SourceShutdown::Quiescent);
    io.native = io.native.with_query_limit(7);
    let mut budget = measurement_budget();
    budget.max_queries = 7;
    let mut bounded = measurement(io, &budget);
    bounded.describe().await.unwrap();
    bounded.begin().await.unwrap();
    assert!(bounded.next_batch().await.unwrap().complete);
    assert_eq!(CollectionStop::from_error(&bounded.recheck().await.err().unwrap()), CollectionStop::QueryLimit);
    assert_eq!(bounded.query_count(), 7);
    assert_eq!(bounded.io.native.starts, 1);
    assert_eq!(bounded.close().await, SourceShutdown::Quiescent);
}
