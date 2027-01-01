//! Native scan and decode qualification against an owned database on disposable loopback SQL Server.
//! Composed snapshot assertions run through the installed binding in `bindings::mssql::scan::full_scan` of `culprit-provider-roster`.
use super::*;
use crate::{
    conn::Pool,
    test_support::{config, full_scan::FullScanFixture},
};
use culprit_model::{Result, SourceState, catalog::MAX_CATALOG_EXPRESSION_BYTES, plan::DefinitionPayload};
use culprit_mssql_knowledge::catalog::sql::{self, CatalogWindow};
use culprit_protocol::{CollectionBudget, SourceShutdown, collector_fleet::IntervalDiscoveryRequest};
use std::sync::Arc;

#[tokio::test]
#[ignore = "requires disposable loopback SQL Server and CULPRIT_MSSQL_SOURCE_TEST_PORT / CULPRIT_MSSQL_SOURCE_TEST_PASSWORD"]
async fn full_scan_uses_bounded_readers_and_retains_schema_and_workload() {
    let mut fixture = FullScanFixture::open().await;
    // Verify the cached and retained statement projections before catalog seeding and full-scan queries populate
    // the database plan cache with dozens of large catalog showplans.
    verify_cached_definitions(fixture.pool()).await;
    fixture.seed_catalog().await;
    let provider = fixture.provider();
    let options = SnapshotOptions { plans: 0, top_queries: 50, ..Default::default() };
    let acquisition = provider.read_snapshot("fixture", &options).await.unwrap();
    let mut outcomes = acquisition.base.sources.clone();
    outcomes.extend(acquisition.workloads.requested.coverage.outcomes());
    for coverage in &acquisition.followup_coverage {
        outcomes.extend(coverage.outcomes());
    }
    for source in [
        crate::sources::TABLES.name,
        crate::sources::INDEXES.name,
        crate::sources::COLUMNS.name,
        crate::sources::QUERY_STORE.name,
        crate::sources::QUERY_FAMILIES.name,
        crate::sources::QUERY_COMPILATION.name,
        crate::sources::QUERY_COSTS.name,
    ] {
        let outcome = outcomes.iter().find(|outcome| outcome.source == source).unwrap();
        assert!(matches!(outcome.state, SourceState::Collected | SourceState::Empty), "{outcome:?}");
    }
    verify_index_usage_start(&acquisition);
    verify_column_definitions_and_restricted_statistics(fixture.port(), fixture.database(), fixture.password()).await;
    // Discovery reads native interval metadata without executing an application statement or inventing a cadence.
    verify_closed_interval_discovery(fixture.pool()).await;
    verify_partition_accounting(fixture.pool()).await;
    verify_object_metadata(fixture.pool()).await;
    verify_trigger_metadata(fixture.pool()).await;
    verify_partition_boundaries(fixture.pool()).await;
    verify_statistics_catalog_change(fixture.pool()).await;
    assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
    drop(provider);
    fixture.drop_database().await;
}

fn verify_index_usage_start(acquisition: &MssqlAcquisition) {
    let indexes = acquisition.originals.catalog.indexes.iter().map(|index| &index.row);
    let counted: Vec<_> = indexes.filter(|index| index.reads.is_some()).collect();
    let since = counted[0].counters_since.as_deref().expect("a start for the counted indexes");
    assert!(chrono::DateTime::parse_from_rfc3339(since).unwrap() < chrono::Utc::now());
    assert!(counted.iter().all(|index| index.counters_since.as_deref() == Some(since)));
    let mut notes = acquisition.base.notes.iter().filter(|note| note.collector == crate::sources::INDEXES.name);
    assert!(notes.next().is_none(), "the start was read, not assumed");
}

/// The batch lists the tables first, and everything after that is about them. So a table that comes meanwhile isn't in the
/// answer, and one that goes has no row left.
async fn verify_statistics_catalog_change(pool: &Arc<Pool>) {
    use crate::read::{Parameter, ReadError};
    const TABLE: &str = "statistics_catalog_drift";
    let select = crate::statistics::select_sql();
    let (listed, rows) = select.split_at(select.rfind("SELECT TOP (@P1)").expect("the rows come last"));
    for change in
        [format!("CREATE TABLE dbo.{TABLE}(id int PRIMARY KEY);"), String::new(), format!("DROP TABLE dbo.{TABLE};")]
    {
        let sql = format!("{listed}{change}{rows}");
        let names = pool
            .observe(|reader| {
                Box::pin(async move {
                    let rows = reader.query(&sql, vec![Parameter::Integer(10_001)], 10_001).await;
                    rows.map_err(ReadError::into_error)?
                        .iter()
                        .map(|row| crate::read::text(row, "table_name"))
                        .collect::<Result<Vec<_>>>()
                })
            })
            .await
            .unwrap();
        assert!(names.iter().any(|name| name != TABLE), "the other tables keep their rows");
        assert_eq!(names.iter().any(|name| name == TABLE), change.is_empty(), "{change}");
    }
}

async fn verify_partition_boundaries(pool: &Arc<Pool>) {
    use crate::{partitions, read::Parameter};
    let native = pool
        .observe(|reader| {
            Box::pin(async move {
                let rows = reader
                    .query(
                        &partitions::select_sql(
                            partitions::Selection::AllIndexes(CatalogWindow::All),
                            MAX_CATALOG_EXPRESSION_BYTES,
                        ),
                        vec![Parameter::Integer(101)],
                        101,
                    )
                    .await
                    .map_err(crate::read::ReadError::into_error)?;
                rows.iter()
                    .map(|row| {
                        culprit_mssql_knowledge::catalog::reads::partitions::fixture::decode(
                            row,
                            MAX_CATALOG_EXPRESSION_BYTES,
                        )
                    })
                    .collect::<Result<Vec<_>>>()
            })
        })
        .await
        .unwrap();
    assert!(native.iter().any(|bound| bound.definition.index_id > 1));
    let null = native.iter().find(|bound| bound.definition.value_is_null == Some(true)).unwrap();
    assert!(null.definition.boundary_id.is_some());
    assert!(null.definition.native_value_type.is_none());
    let date = native
        .iter()
        .find(|bound| {
            bound.definition.table_name == "partition_date_fixture" && bound.definition.value_is_null == Some(false)
        })
        .unwrap();
    assert!(date.definition.boundary_on_right);
    assert_eq!(date.definition.native_value_type.as_deref(), Some("datetime2"));
    assert_eq!(date.definition.parameter_type, "datetime2");
    assert!(date.raw_display_value.as_deref().unwrap().contains("2026-11-10"));
    let empty = native.iter().find(|bound| bound.definition.table_name == "partition_empty_fixture").unwrap();
    assert_eq!(empty.definition.fanout, 1);
    assert!(empty.definition.boundary_id.is_none());
}

async fn verify_trigger_metadata(pool: &Arc<Pool>) {
    use crate::{read::Parameter, triggers};
    let native = pool
        .observe(|reader| {
            Box::pin(async move {
                let rows = reader
                    .query(
                        &triggers::select_sql(triggers::Selection::AllDml(CatalogWindow::All)),
                        vec![Parameter::Integer(101)],
                        101,
                    )
                    .await
                    .map_err(crate::read::ReadError::into_error)?;
                rows.iter()
                    .map(culprit_mssql_knowledge::catalog::triggers::MssqlDmlTrigger::decode)
                    .collect::<Result<Vec<_>>>()
            })
        })
        .await
        .unwrap();
    assert_eq!(native.len(), 3);
    let disabled = native.iter().find(|trigger| trigger.name == "disabled_trigger_fixture").unwrap();
    assert!(disabled.disabled);
    let view = native.iter().find(|trigger| trigger.name == "view_trigger_fixture").unwrap();
    assert!(view.instead_of);
    assert_eq!(view.parent_type, "V");
    assert!(native.iter().all(|trigger| trigger.event_metadata_complete()));
}

async fn verify_column_definitions_and_restricted_statistics(port: u16, database: &str, password: &str) {
    let permission_pool = Arc::new(Pool::new(config(port, database, password, "culprit"), None));
    permission_pool
        .observe(|reader| {
            Box::pin(async move {
                use crate::read::Parameter;
                let rows = reader
                    .query(
                        &crate::columns::select_sql(MAX_CATALOG_EXPRESSION_BYTES),
                        vec![Parameter::Integer(1000)],
                        1000,
                    )
                    .await
                    .map_err(crate::read::ReadError::into_error)?;
                let column = rows
                    .iter()
                    .map(|row| {
                        culprit_mssql_knowledge::catalog::reads::columns::fixture::decode(
                            row,
                            MAX_CATALOG_EXPRESSION_BYTES,
                        )
                    })
                    .collect::<Result<Vec<_>>>()?
                    .into_iter()
                    .find(|column| {
                        column.definition.table_name == "column_definition_fixture" && column.definition.name == "owner"
                    })
                    .unwrap();
                assert!(!serde_json::to_string(&column.definition).unwrap().contains("fixture-secret"));
                let checks = reader
                    .query(
                        &crate::check_constraints::select_sql(MAX_CATALOG_EXPRESSION_BYTES, CatalogWindow::All),
                        vec![Parameter::Integer(1000)],
                        1000,
                    )
                    .await
                    .map_err(crate::read::ReadError::into_error)?;
                let checks = checks
                    .iter()
                    .map(|row| {
                        culprit_mssql_knowledge::catalog::check_constraints::fixture::decode(
                            row,
                            MAX_CATALOG_EXPRESSION_BYTES,
                        )
                    })
                    .collect::<Result<Vec<_>>>()?;
                let check = checks.iter().find(|check| check.name == "ck_amount_fixture").unwrap();
                assert!(check.disabled && !check.trusted);
                assert_eq!(check.parent_table, "column_definition_fixture");

                reader
                    .query("EXECUTE AS USER='catalog_viewer'", vec![], 1)
                    .await
                    .map_err(crate::read::ReadError::into_error)?;
                let statistics = crate::statistics::application(reader).await?;
                assert!(
                    !statistics.properties_complete,
                    "catalog visibility cannot establish readable statistics properties"
                );
                assert!(
                    statistics.statistics.iter().any(|stat| stat.name == "stats_amount_fixture" && stat.rows.is_none())
                );
                Ok(())
            })
        })
        .await
        .unwrap();
    drop(permission_pool);
}

async fn verify_closed_interval_discovery(pool: &Arc<Pool>) {
    let until = chrono::Utc::now();
    let discovery = IntervalDiscoveryRequest {
        from: (until - chrono::Duration::days(1)).to_rfc3339(),
        until: until.to_rfc3339(),
        cursor: None,
        limit: 8,
        budget: Default::default(),
    };
    pool.observe(|reader| {
        Box::pin(async move {
            use crate::query_store::intervals;
            let (at, metadata_from) = intervals::clock(reader).await?;
            let page = intervals::page(reader, &discovery, &at, None).await?;
            // Every interval ends after the earliest native start. The host clock used for the
            // discovery bounds can fall between SQL Server ticks and cannot name a cursor.
            let after = intervals::Position { end: metadata_from.expect("Query Store has an interval"), id: 1 };
            let resumed = intervals::page(reader, &discovery, &at, Some(&after)).await?;
            assert_eq!(resumed, page);
            assert!(page.iter().all(|interval| {
                chrono::DateTime::parse_from_rfc3339(&interval.until).unwrap()
                    <= chrono::DateTime::parse_from_rfc3339(&at).unwrap()
            }));
            Ok(())
        })
    })
    .await
    .unwrap();
}

async fn verify_partition_accounting(pool: &Arc<Pool>) {
    pool.observe(|reader| {
        Box::pin(async move {
            let native = crate::tables::application(reader, true).await?;
            let catalog = crate::tables::application(reader, false).await?;
            let full =
                native.tables.iter().map(|table| &table.row).find(|table| table.name == "storage_fixture").unwrap();
            let fallback =
                catalog.tables.iter().map(|table| &table.row).find(|table| table.name == "storage_fixture").unwrap();
            assert_eq!(full.rows, Some(2.0));
            assert_eq!(fallback.rows, Some(2.0), "allocation kinds cannot multiply partition row counts");
            assert!(full.lob_bytes.is_some_and(|bytes| bytes > 0.0));
            assert!(full.overflow_bytes.is_some_and(|bytes| bytes > 0.0));
            assert_eq!(fallback.total_bytes, full.total_bytes);
            assert_eq!(fallback.data_bytes, full.data_bytes);
            assert_eq!(fallback.index_bytes, full.index_bytes);
            assert_eq!(fallback.in_row_bytes, full.in_row_bytes);
            assert_eq!(fallback.lob_bytes, full.lob_bytes);
            assert_eq!(fallback.overflow_bytes, full.overflow_bytes);
            let indexes = crate::indexes::application(reader, crate::indexes::IndexState::Use).await?.table_indexes;
            let catalog_indexes =
                crate::indexes::application(reader, crate::indexes::IndexState::CatalogSize).await?.table_indexes;
            for index in indexes.iter().map(|index| &index.row).filter(|index| index.table == "storage_fixture") {
                let fallback = catalog_indexes
                    .iter()
                    .map(|index| &index.row)
                    .find(|candidate| candidate.table == index.table && candidate.name == index.name)
                    .unwrap();
                assert!(index.size_bytes.is_some_and(|bytes| bytes > 0.0));
                assert_eq!(fallback.size_bytes, index.size_bytes);
            }
            assert!(
                catalog_indexes
                    .iter()
                    .map(|index| &index.row)
                    .find(|index| index.table == "columnstore_fixture")
                    .unwrap()
                    .size_bytes
                    .is_none()
            );
            let columnstore = catalog
                .tables
                .iter()
                .map(|table| &table.row)
                .find(|table| table.name == "columnstore_fixture")
                .unwrap();
            assert_eq!(columnstore.rows, Some(2.0));
            assert!(columnstore.total_bytes.is_none());
            assert!(columnstore.data_bytes.is_none());
            Ok(())
        })
    })
    .await
    .unwrap();
}

async fn verify_object_metadata(pool: &Arc<Pool>) {
    let mut reader = crate::read::ReadSession::application(pool.clone());
    let rows = reader
        .query(
            &sql::objects(sql::ObjectSelection::All(CatalogWindow::All)),
            vec![crate::read::Parameter::Integer(10_001)],
            10_001,
        )
        .await
        .map_err(crate::read::ReadError::into_error)
        .unwrap();
    let objects = rows
        .iter()
        .map(culprit_mssql_knowledge::catalog::objects::MssqlCatalogObject::decode)
        .collect::<Result<Vec<_>>>()
        .unwrap();
    let object = objects.iter().find(|object| object.name == "scan_fixture").unwrap();
    assert_eq!(object.native_type, "U");
    assert!(!object.modified_without_offset.ends_with('Z'));
    let events =
        culprit_mssql_knowledge::catalog::reads::changes::changes(&mut reader, "2000-01-01T00:00:00Z").await.unwrap();
    assert!(events.iter().any(|event| event.title.render().contains("scan_fixture")));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

async fn verify_cached_definitions(pool: &Arc<Pool>) {
    use crate::{
        cached_definitions,
        read::{Parameter, ReadError, ReadSession},
        retained_definitions,
    };
    let mut reader = ReadSession::application(pool.clone());
    let limits = cached_definitions::Limits::from_budget(&CollectionBudget::default()).unwrap();
    let rows = cached_definitions::listed::rows(&mut reader, &limits, 501).await.unwrap();
    let definitions = rows
        .iter()
        .map(|row| {
            cached_definitions::original(row, &limits, None, crate::conn::standalone_owner())
                .map(|read| read.definition)
        })
        .collect::<Result<Vec<_>>>()
        .unwrap();
    let canary = definitions
        .iter()
        .find(|definition| matches!(&definition.statement.payload, DefinitionPayload::Available { text, .. } if text.contains("scan_workload_canary")))
        .unwrap();
    assert!(canary.estimated_plan.payload.is_available());
    assert!(canary.estimated_plan.native_sha256.is_some());
    let layout = retained_definitions::layout(&mut reader, &CollectionBudget::default()).await.unwrap().unwrap();
    assert_eq!(layout.database_setting, Some(true));
    let rows = reader
        .query(
            &culprit_mssql_knowledge::plan_cache::reads::retained_definitions::retained_definitions_fixture::select_sql(
                &layout,
            ),
            vec![Parameter::Integer(501)],
            501,
        )
        .await
        .map_err(ReadError::into_error)
        .unwrap();
    let retained = rows
        .iter()
        .map(|row| {
            culprit_mssql_knowledge::plan_cache::reads::retained_definitions::fixture::original(
                row,
                &layout,
                None,
                crate::conn::standalone_owner(),
            )
            .map(|read| read.definition)
        })
        .collect::<Result<Vec<_>>>()
        .unwrap();
    assert!(retained.iter().any(|definition| definition.context.identity == canary.context.identity
        && definition.batch_plan.payload.is_available()));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
