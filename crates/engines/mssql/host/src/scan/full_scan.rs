//! Composed full-scan qualification against an owned database on disposable loopback SQL Server.
use super::super::MssqlBinding;
use culprit_core::SnapshotDraft as Snapshot;
use culprit_model::{catalog::ConstraintKind, coverage::SourceState, snapshot_options::SnapshotOptions};
use culprit_mssql_provider::{native_test_support::FullScanFixture, sources};
use culprit_protocol::SourceShutdown;
use culprit_provider_contract::ProviderReads;

#[tokio::test]
#[ignore = "requires disposable loopback SQL Server and CULPRIT_MSSQL_SOURCE_TEST_PORT / CULPRIT_MSSQL_SOURCE_TEST_PASSWORD"]
async fn full_scan_composes_schema_workload_recommendations_triggers_and_partitions() {
    let mut fixture = FullScanFixture::open().await;
    fixture.seed_catalog().await;
    let binding = MssqlBinding(fixture.provider());
    let options = SnapshotOptions { plans: 0, top_queries: 50, ..Default::default() };
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&culprit_mssql_portable::ID).unwrap();
    let result = binding.acquire("fixture", &options).await.unwrap().compose(owner, &roster).unwrap();
    assert_catalog_snapshot(&result);
    verify_recommendation_links(&fixture, &result).await;
    let trigger_table = result.tables.iter().find(|table| table.name == "scan_fixture").unwrap();
    assert_eq!(
        trigger_table.storage.as_ref().unwrap().parsed_options().triggers().collect::<Vec<_>>(),
        [("audit:fixture", "IU")]
    );
    let partition_table = result.tables.iter().find(|table| table.name == "partition_left_fixture").unwrap();
    assert!(
        partition_table
            .storage
            .as_ref()
            .unwrap()
            .parsed_options()
            .partition_bounds()
            .all(|bound| bound.contains("LESS THAN OR EQUAL"))
    );
    assert_eq!(binding.source_shutdown(), SourceShutdown::Quiescent);
    drop(binding);
    fixture.drop_database().await;
}

fn assert_catalog_snapshot(result: &Snapshot) {
    assert!(result.tables.iter().any(|table| table.schema == "dbo" && table.name == "scan_fixture"));
    assert!(result.indexes.iter().any(|index| index.schema == "dbo" && index.table == "scan_fixture"));
    let key = result.foreign_keys.iter().find(|key| key.name == "FK_fixture_child_parent").unwrap();
    assert_eq!(key.columns, vec!["parent\u{1f}key", "second"]);
    assert_eq!(key.ref_columns, vec!["first", "other"]);
    assert_eq!(key.delete_rule.as_deref(), Some("CASCADE"));
    assert!(result.constraints.iter().any(|issue| issue.name == key.name && issue.disabled));
    assert!(
        result
            .constraints
            .iter()
            .any(|issue| issue.name == "ck_amount_fixture" && issue.disabled && issue.kind == ConstraintKind::Check)
    );
    let unusual = result.indexes.iter().find(|index| index.name == "ix_unusual_column_fixture").unwrap();
    assert_eq!(unusual.columns, vec!["parent\u{1f}key DESC"]);
    assert_eq!(unusual.include, vec!["second"]);
    let spatial = result.indexes.iter().find(|index| index.name == "ix_spatial_fixture").unwrap();
    assert!(spatial.reads.is_none() && spatial.writes.is_none(), "unsupported usage cannot become zero");
    let column = result
        .columns
        .iter()
        .find(|column| column.table == "column_definition_fixture" && column.name == "owner")
        .unwrap();
    assert_eq!(column.data_type, "nvarchar(40)");
    assert_eq!(column.default.as_deref(), Some("(N'fixture-secret')"));
    assert!(
        result
            .columns
            .iter()
            .any(|column| column.table == "column_definition_fixture" && column.name == "adjusted" && column.generated)
    );
    assert!(result.statistics.iter().any(|stats| stats.name == "stats_amount_fixture" && stats.rows == Some(2.0)));
    assert!(result.workload.as_ref().unwrap().queries.iter().any(|query| query.text.contains("scan_workload_canary")));
    for source in [
        sources::TABLES.name,
        sources::INDEXES.name,
        sources::COLUMNS.name,
        sources::QUERY_STORE.name,
        sources::QUERY_FAMILIES.name,
        sources::QUERY_COMPILATION.name,
        sources::QUERY_COSTS.name,
    ] {
        let outcome = result.sources.iter().find(|outcome| outcome.source == source).unwrap();
        assert!(matches!(outcome.state, SourceState::Collected | SourceState::Empty), "{outcome:?}");
    }
}

async fn verify_recommendation_links(fixture: &FullScanFixture, result: &Snapshot) {
    let native_recommendations = fixture.native_missing_index_rows().await;
    let recommendation =
        result.missing_indexes.iter().find(|index| index.table == "missing_index_fixture").unwrap_or_else(|| {
            panic!(
                "Missing-index fixture was not returned; native: {native_recommendations:?}; outcomes: {:?}",
                result
                    .sources
                    .iter()
                    .filter(|source| source.source == sources::MISSING_INDEXES.name)
                    .collect::<Vec<_>>()
            )
        });
    assert_eq!(recommendation.equality, vec!["tenant]id"]);
    assert!(!recommendation.query_hashes.is_empty());
}
