//! Pure driver tests for Hyperscale log components: wait classification, layout recheck and shutdown.
use super::*;
use crate::LogicalRead::HyperscaleLogComponents;
use culprit_mssql_knowledge::resources::hyperscale_log_components::fixture::{layout_row, native_row};
use culprit_read::NativePagedCapture;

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
