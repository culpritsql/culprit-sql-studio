//! Native ownership and shutdown pins. The canonical archive and assessment assertions run in Workspace.
use super::super::super::compilation_fixture::{FIRST, LAST, RecordedStream, measured_authority, native};
use super::super::*;
use crate::LogicalRead::QueryCompilation;
use crate::read::session_work::SessionWork;

type MeasurementSource = BoundLogical<RecordedStream>;
fn measurement_request() -> CollectionRequest {
    CollectionRequest {
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::QueryCompilation)),
        budget: CollectionBudget { max_queries: 8, ..Default::default() },
        ..request()
    }
}
fn measured(before: Rec, after: Rec, shutdown: SourceShutdown) -> MeasurementSource {
    measurement(native(before, after, shutdown), &measurement_request())
}
fn measurement(native: StreamingRead, request: &CollectionRequest) -> MeasurementSource {
    let io = RecordedStream { native, work: SessionWork::default() };
    logical_source_with_purpose(
        io,
        request,
        "fixture.invalid".into(),
        1433,
        QueryCompilation,
        SnapshotPurpose::NativeCostMeasurement,
    )
    .unwrap()
}

#[tokio::test]
async fn a_changed_owner_or_uncertain_close_cannot_turn_measurement_into_settled_native_evidence() {
    for shutdown in [SourceShutdown::Quiescent, SourceShutdown::Unconfirmed] {
        let after = replace(&measured_authority(LAST, 17), &[("local_process_id", Val::Int(12))]);
        let mut source = measured(measured_authority(FIRST, 10), after, shutdown);
        source.describe().await.unwrap();
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Changed);
        assert_eq!(source.query_count(), 8);
        assert_eq!(source.close().await, shutdown);
        let metrics = source.read_metrics().unwrap();
        let culprit_core::telemetry::NativeSessionReadWork::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlSessionReadWork(work),
        )) = metrics.native_session_work.as_deref().unwrap()
        else {
            panic!()
        };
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
    let mut boxed = measurement(io, &measurement_request());
    assert_eq!(boxed.describe().await.unwrap_err().code, culprit_core::ErrorCode::Unsupported);
    assert_eq!(boxed.query_count(), 1);
    assert_eq!(boxed.reader().native().io.native.starts, 0);
    assert_eq!(boxed.close().await, SourceShutdown::Quiescent);

    let mut io = native(measured_authority(FIRST, 10), measured_authority(LAST, 17), SourceShutdown::Quiescent);
    io.native = io.native.with_query_limit(7);
    let mut request = measurement_request();
    request.budget.max_queries = 7;
    let mut bounded = measurement(io, &request);
    bounded.describe().await.unwrap();
    bounded.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
    assert_eq!(CollectionStop::from_error(&bounded.finish().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(bounded.query_count(), 7);
    assert_eq!(bounded.reader().native().io.native.starts, 1);
    assert_eq!(bounded.close().await, SourceShutdown::Quiescent);
}
