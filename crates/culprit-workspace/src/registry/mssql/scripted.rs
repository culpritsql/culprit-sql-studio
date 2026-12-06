//! Script the SQL reads beneath an installed provider, including its original settlement boundary.
use super::MssqlBinding;
use culprit_core::{TelemetryProvider, telemetry::*};
use culprit_mssql_provider::native_test_support::scripted::{self, ScriptError};

#[tokio::test]
async fn the_installed_source_owns_its_only_scripted_reader_and_settles_a_failed_acquisition() {
    let (driver, trace) = scripted::provider(
        "fixture.invalid",
        1433,
        Some(1),
        vec![Err(ScriptError::Stopped(CollectionStop::Cancelled))],
    )
    .unwrap();
    let binding = MssqlBinding(driver);
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Settings),
        budget: CollectionBudget::default(),
    };
    let mut source = binding.telemetry_source(&request).unwrap();
    let mut other = binding.telemetry_source(&request).unwrap();
    assert!(trace.calls().is_empty());
    assert_eq!(CollectionStop::from_error(&other.describe().await.unwrap_err()), CollectionStop::SourceUnavailable);
    assert_eq!(other.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 0);
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::Cancelled);
    assert_eq!(source.query_count(), 1);
    assert_eq!(trace.calls().len(), 1);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
}
