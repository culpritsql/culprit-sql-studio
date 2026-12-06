//! Read every installed catalog dataset and reopen its sealed original under the same owner.
use super::OwnedCaptures;
use culprit_core::{Result, telemetry::*};
use culprit_mssql_provider::native_test_support::{
    OwnedSourceFixture, finish_case, receipt_directory, require_active, save_cost_receipt,
};
use culprit_read::cancellation::CollectionCancellation;
use std::time::Duration;

const CASE_TIMEOUT: Duration = Duration::from_secs(45);
const READER_QUERY_CAP: u32 = 12;

#[tokio::test]
#[ignore = "requires the nonce-owned loopback SQL16 supervisor and private receipt directory; correctness only, no production cost or automatic admission"]
async fn every_native_catalog_reopens_the_completed_original_with_the_same_local_owner_and_caller_budget() {
    let cancellation = CollectionCancellation::default();
    let deadline = tokio::time::Instant::now() + CASE_TIMEOUT;
    let (expired, result) = finish_case(deadline, &cancellation, prove(&cancellation)).await;
    result.expect("owned native catalog capture and reopening");
    assert!(!expired, "owned native catalog body exceeded its deadline");
}

async fn prove(cancellation: &CollectionCancellation) -> Result<()> {
    let fixture = OwnedSourceFixture::open("native-catalog-correctness").await?;
    require_active(cancellation)?;
    fixture.prepare_catalog().await?;
    let mut captures = OwnedCaptures::new(fixture.provider())?;
    let datasets = [
        SnapshotDataset::Tables,
        SnapshotDataset::Columns,
        SnapshotDataset::Indexes,
        SnapshotDataset::Mssql(MssqlDataset::IndexOperations),
        SnapshotDataset::Statistics,
        SnapshotDataset::ForeignKeys,
        SnapshotDataset::CheckConstraints,
        SnapshotDataset::Objects,
        SnapshotDataset::Triggers,
        SnapshotDataset::Partitions,
        SnapshotDataset::Mssql(MssqlDataset::MissingIndexes),
    ];
    let mut observations = Vec::new();
    for dataset in datasets {
        require_active(cancellation)?;
        eprintln!("owned native catalog phase: {dataset:?}");
        let captured = captures.capture(CollectionSelection::plain_snapshot(dataset), cancellation).await?;
        let source = captured.source()?;
        let context = source.snapshot_read_context()?;
        assert_eq!(captured.manifest.status, CollectionStatus::Complete, "{dataset:?}");
        assert!(context.has_qualified_local_owner(), "{dataset:?}");
        assert_eq!(context.database_writable, Some(true), "{dataset:?}");
        assert!(source.target.database().is_some_and(|database| database.incarnation.is_none()));
        assert!(matches!(
            source.observation,
            SourceObservation::Snapshot { header: Some(SnapshotCaptureHeader::LocalResource { .. }), scope: None, .. }
        ));
        assert!(captured.manifest.source_queries <= READER_QUERY_CAP, "{dataset:?}");
        let metrics = captured.manifest.read_metrics.as_ref().expect("native owner settlement metrics");
        assert!(!metrics.has_unconfirmed_work(), "{dataset:?}");
        assert_eq!(metrics.active_tasks, 0);
        assert_eq!(metrics.untracked_tasks, 0);
        if dataset != SnapshotDataset::Mssql(MssqlDataset::MissingIndexes) {
            assert!(!captured.records.is_empty(), "seeded native {dataset:?} was unexpectedly empty");
        }
        captures.verify_retained(&captured).await?;
        observations.push(serde_json::json!({
            "dataset": dataset,
            "source": source,
            "manifest": captured.manifest,
            "records": captured.records.len(),
        }));
    }
    save_cost_receipt(
        &receipt_directory(),
        "mssql-native-catalogs-correctness",
        &serde_json::json!({
            "observations": observations,
            "reader_query_cap_per_capture": READER_QUERY_CAP,
            "fixture_setup_dispatches": 1,
            "total_query_cap_per_capture_including_setup": READER_QUERY_CAP + 1,
            "qualification": "unqualified",
            "native_cost_qualified": false,
            "automatic_admission": false,
            "limitations": "SQL16 edition3 writable fixture only; not MI/Azure/readable/cardinality/load/cancellation cost qualification",
        }),
    )
}
