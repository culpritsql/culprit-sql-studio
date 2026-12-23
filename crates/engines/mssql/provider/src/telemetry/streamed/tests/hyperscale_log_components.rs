//! Pure driver tests for Hyperscale log components: wait classification, layout recheck and shutdown.
use super::*;
use crate::LogicalRead::HyperscaleLogComponents;
use crate::telemetry::hyperscale_log_components::tests::{layout_row, native_row};
use culprit_protocol::ActivityWaitClass;
use culprit_read::NativePagedCapture;

#[test]
fn only_native_log_rate_wait_types_are_classified_for_the_new_source_question() {
    for wait in [
        "LOG_RATE_GOVERNOR",
        "RBIO_RG_STORAGE",
        "RBIO_RG_REPLICA",
        "RBIO_RG_DESTAGE",
        "RBIO_RG_LOCALDESTAGE",
        "RBIO_RG_GEOREPLICA",
        "RBIO_RG_STORAGE_CHECKPOINT",
        "RBIO_RG_MIGRATION_TARGET",
    ] {
        assert_eq!(
            culprit_mssql_knowledge::activity::waits::activity_wait_class(wait),
            Some(ActivityWaitClass::LogRateGovernance),
            "{wait}"
        );
    }
    for wait in ["WRITELOG", "PAGEIOLATCH_SH", "RBIO_RG_UNKNOWN", "LOG_RATE_GOVERNOR_FOREIGN"] {
        assert_eq!(culprit_mssql_knowledge::activity::waits::activity_wait_class(wait), None, "{wait}");
    }
}

#[tokio::test]
async fn hyperscale_logical_reader_rejects_layout_drift_and_settles_close() {
    let drifted = replace(&layout_row(), &[("supported_columns", Val::Int(9))]);
    let io = StreamingRead {
        native: FakeRead::new(vec![
            Ok(vec![culprit_mssql_knowledge::plan_cache::reads::grants::fixture::platform()]),
            Ok(vec![culprit_mssql_knowledge::plan_cache::reads::grants::fixture::authority("2020-01-01T06:02:00Z")]),
            Ok(vec![pressure()]),
            Ok(vec![layout_row()]),
            Ok(vec![pressure()]),
            Ok(vec![drifted]),
            Ok(vec![culprit_mssql_knowledge::plan_cache::reads::grants::fixture::authority("2020-01-01T06:02:01Z")]),
        ]),
        batches: vec![batch(native_row(), true)].into(),
        starts: 0,
        pause_batches: false,
    };
    let budget = crate::telemetry::hyperscale_log_components::bounded_budget(&CollectionBudget::upper_limits());
    let mut reader = LogicalReader::new(
        io,
        HyperscaleLogComponents,
        &budget,
        None,
        "fixture.invalid".into(),
        1433,
        SnapshotPurpose::Dataset,
    );
    reader.describe().await.unwrap();
    reader.begin().await.unwrap();
    assert!(reader.next_batch().await.unwrap().complete);
    assert!(reader.recheck().await.is_err());
    assert_eq!(reader.query_count(), 7);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
