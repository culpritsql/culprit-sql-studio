use super::focus_fixture::{self as test_support, Reader as NativeReader};
use culprit_core::{
    read_adapter::{BoundFrozenReader, FrozenSource, bind_yugabyte_progress},
    telemetry::*,
};
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::request_work::FocusedRequestRead;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};
use culprit_yugabyte_knowledge::maintenance_progress::YsqlMaintenanceProgressObservation;
use culprit_yugabyte_provider::{ProgressReader, progress_budget as bounded_budget};
fn frozen(
    io: NativeReader,
) -> FrozenSource<BoundFrozenReader<FocusedRequestRead<YsqlMaintenanceProgressObservation>, ClientReadMetrics>> {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_request_snapshot(
            SnapshotDataset::MaintenanceProgress,
            Box::new(test_support::original_focus()),
        ),
        budget: bounded_budget(&CollectionBudget::default()),
    };
    let reader = ProgressReader::from_test_session(
        io,
        "fixture.invalid".into(),
        9,
        test_support::original_focus().request_origin().into_owned(),
        request.budget.clone(),
    );
    FrozenSource::new(BoundFrozenReader::new(Box::new(reader), bind_yugabyte_progress, Into::into), &request).unwrap()
}
#[tokio::test]
async fn native_owner_is_held_through_frozen_paging_and_closed_without_a_second_reader() {
    let mut source = frozen(test_support::scripted_reader());
    let description = source.describe().await.unwrap();
    assert!(description.partition_is_consistent());
    let queries = source.query_count();
    assert!(matches!(
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap(),
        CollectionRead::Page { next_cursor: None, .. }
    ));
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), queries, "paging and verification cannot reacquire native work");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(source.describe().await.is_err());
    assert_eq!(source.query_count(), queries);
}
#[tokio::test]
async fn cancellation_and_unconfirmed_close_are_explicit_and_never_retried() {
    let mut io = test_support::scripted_reader();
    io.replies[4] = Err(CollectionStop::Cancelled.error());
    let mut source = frozen(io);
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::Cancelled);
    let queries = source.query_count();
    assert!(source.finish().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.query_count(), queries);
    let mut io = test_support::scripted_reader();
    io.unconfirmed = true;
    let mut source = frozen(io);
    source.describe().await.unwrap();
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
}
