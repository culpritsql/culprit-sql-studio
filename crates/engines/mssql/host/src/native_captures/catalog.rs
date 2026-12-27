//! Read every installed catalog dataset and reopen its sealed original under the same owner.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;

use super::OwnedCaptures;
use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_mssql_provider::native_test_support::{
    FullTextFixture, OwnedSourceFixture, TableRetentionLayout, finish_case, receipt_directory, require_active,
    save_cost_receipt,
};
use culprit_protocol::{CollectionStatus, CollectionSubject};
use futures_util::FutureExt;
use std::{collections::BTreeMap, panic::AssertUnwindSafe, time::Duration};
use tokio_util::sync::CancellationToken;

const CASE_TIMEOUT: Duration = Duration::from_secs(45);

#[tokio::test]
#[ignore = "requires the nonce-owned loopback SQL16 supervisor and private receipt directory; correctness only, no production cost or automatic admission"]
async fn every_native_catalog_reopens_the_completed_original_with_the_same_local_owner_and_caller_budget() {
    let cancellation = CancellationToken::new();
    let deadline = tokio::time::Instant::now() + CASE_TIMEOUT;
    let (expired, result) = finish_case(deadline, &cancellation, prove(&cancellation)).await;
    result.expect("owned native catalog capture and reopening");
    assert!(!expired, "owned native catalog body exceeded its deadline");
}

async fn prove(cancellation: &CancellationToken) -> Result<()> {
    let fixture = OwnedSourceFixture::open("native-catalog-correctness").await?;
    require_active(cancellation)?;
    fixture.prepare_catalog().await?;
    let mut captures = OwnedCaptures::new(fixture.provider())?;
    let datasets = [
        SnapshotDataset::Tables,
        SnapshotDataset::Columns,
        SnapshotDataset::Indexes,
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::IndexOperations)),
        SnapshotDataset::Statistics,
        SnapshotDataset::ForeignKeys,
        SnapshotDataset::CheckConstraints,
        SnapshotDataset::Objects,
        SnapshotDataset::Triggers,
        SnapshotDataset::Partitions,
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::MissingIndexes)),
    ];
    let mut observations = Vec::new();
    for dataset in datasets {
        require_active(cancellation)?;
        eprintln!("owned native catalog phase: {dataset:?}");
        let selection = CollectionSelection::plain_snapshot(dataset);
        let captured = captures.capture_scheduled(selection.clone(), cancellation).await?;
        let subject = CollectionSubject::Database;
        // How much a list sends depends on how many tables the other tests have left in this database.
        let declared =
            OwnedCaptures::bound_request(CollectionRequest { subject, selection, budget: Default::default() })?.budget;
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
        let (sent, may_send) = (captured.manifest.source_queries, declared.max_queries);
        assert!(sent <= may_send, "{dataset:?} sent {sent} queries and may send {may_send}");
        let metrics = captured.manifest.read_metrics.as_ref().expect("native owner settlement metrics");
        assert!(!metrics.has_unconfirmed_work(), "{dataset:?}");
        assert_eq!(metrics.active_tasks, 0);
        assert_eq!(metrics.untracked_tasks, 0);
        if dataset != SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::MissingIndexes)) {
            assert!(!captured.records.is_empty(), "seeded native {dataset:?} was unexpectedly empty");
        }
        captures.verify_retained(&captured).await?;
        observations.push(serde_json::json!({
            "dataset": dataset,
            "source": source,
            "manifest": captured.manifest,
            "records": captured.records.len(),
            "reader_query_cap": may_send,
        }));
    }
    save_cost_receipt(
        &receipt_directory(),
        "mssql-native-catalogs-correctness",
        &serde_json::json!({
            "observations": observations,
            "fixture_setup_dispatches": 1,
            "qualification": "unqualified",
            "native_cost_qualified": false,
            "automatic_admission": false,
            "limitations": "SQL16 edition3 writable fixture only; not MI/Azure/readable/cardinality/load/cancellation cost qualification",
        }),
    )
}

#[tokio::test]
#[ignore = "requires disposable loopback SQL Server 2017+ (major >= 14) and CULPRIT_MSSQL_SOURCE_TEST_PORT / CULPRIT_MSSQL_SOURCE_TEST_PASSWORD; no native FTS installation required"]
async fn owned_tables_binding_round_trips_live_ordinary_and_temporal_telemetry_records() {
    let owned = OwnedSourceFixture::open("culprit-tables-wire").await.unwrap();
    let mut fixture = FullTextFixture::new(&owned);
    let body = AssertUnwindSafe(async {
        fixture.initialize(false).await?;
        fixture.initialize_temporal(TableRetentionLayout::Available).await?;
        let [current_name, history_name] = fixture.temporal_names();
        let plain_name = fixture.plain_table();
        let indexed_name = fixture.indexed_table();

        let finite = capture_live_tables(&fixture, &[&plain_name, &indexed_name, &current_name, &history_name]).await?;
        for name in [&plain_name, &indexed_name] {
            let table = &finite[name];
            assert_eq!(table.full_text.availability, culprit_mssql::catalog::MssqlCatalogAvailability::Available);
            assert!(table.full_text.index.is_none());
        }
        let current = &finite[&current_name];
        let history = &finite[&history_name];
        assert_eq!(current.temporal_configuration.temporal_type, Some(2));
        assert_eq!(
            current.temporal_configuration.temporal_type_desc.as_deref(),
            Some("SYSTEM_VERSIONED_TEMPORAL_TABLE")
        );
        assert_eq!(current.temporal_configuration.history_table_id, Some(history.identity.object_id));
        assert_eq!(current.temporal_configuration.history_retention_period, Some(6));
        assert_eq!(current.temporal_configuration.history_retention_period_unit, Some(5));
        assert_eq!(history.temporal_configuration.temporal_type, Some(1));
        assert_eq!(history.temporal_configuration.temporal_type_desc.as_deref(), Some("HISTORY_TABLE"));
        assert_eq!(history.temporal_configuration.history_table_id, None);

        fixture.infinite_temporal_retention().await?;
        let infinite =
            capture_live_tables(&fixture, &[&plain_name, &indexed_name, &current_name, &history_name]).await?;
        assert_eq!(infinite[&current_name].temporal_configuration.history_retention_period_unit, Some(-1));
        assert_eq!(
            infinite[&current_name].temporal_configuration.history_retention_period_unit_desc.as_deref(),
            Some("INFINITE")
        );
        Ok::<(), culprit_model::error::Error>(())
    })
    .catch_unwind()
    .await;
    let cleanup = AssertUnwindSafe(fixture.cleanup()).catch_unwind().await;
    match body {
        Err(panic) => std::panic::resume_unwind(panic),
        Ok(Err(error)) => panic!("live tables binding round-trip failed: {error:?}"),
        Ok(Ok(())) => {}
    }
    cleanup.expect("tables fixture cleanup returned").expect("only owned tables removed");
}

async fn capture_live_tables(
    fixture: &FullTextFixture<'_>,
    owned_names: &[&str],
) -> Result<BTreeMap<String, culprit_mssql::catalog::tables::MssqlTableSnapshot>> {
    let mut captures = OwnedCaptures::new(fixture.population_provider())?;
    let captured = captures
        .capture(CollectionSelection::plain_snapshot(SnapshotDataset::Tables), &CancellationToken::new())
        .boxed_local()
        .await?;
    assert_eq!(captured.manifest.status, CollectionStatus::Complete);
    let mut found = BTreeMap::new();
    for exported in &captured.records {
        let round_tripped: TelemetryRecord =
            serde_json::from_slice(&serde_json::to_vec(&exported.record).unwrap()).unwrap();
        assert_eq!(round_tripped, exported.record);
        let TelemetryRecord::Operational(observation) = &round_tripped else {
            return Err(culprit_mssql::row::invalid_data());
        };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlTable(table),
        )) = &observation.body
        else {
            return Err(culprit_mssql::row::invalid_data());
        };
        if table.schema == "dbo" && owned_names.iter().any(|name| *name == table.name) {
            assert!(found.insert(table.name.clone(), (**table).clone()).is_none());
        }
    }
    assert_eq!(found.len(), owned_names.len(), "every owned ordinary and temporal table captured through binding");
    captures.verify_retained(&captured).boxed().await?;
    Ok(found)
}
