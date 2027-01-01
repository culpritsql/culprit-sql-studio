//! The writer composes the same readback adapter with an explicit ingestion capability.
use crate::{
    client::{InsertData, QueryTransport},
    evidence::ClickHouseReadStore,
    ingestion::IngestionTransport,
};
use async_trait::async_trait;
use culprit_evidence::analytical::{
    read_store::{AnalyticalReadStore, BoundReadback},
    write_store::{AnalyticalStore, BatchUpload, DeliveryAttempt, Submission, TableColumns},
};
use culprit_evidence::delivery::recovery::RangeProof;
use culprit_model::{Result, error_detail::DeliveryProblem};
use std::sync::Arc;

pub struct ClickHouseStore {
    read: ClickHouseReadStore,
    ingestion: Arc<dyn IngestionTransport>,
}
impl ClickHouseStore {
    pub fn new(query: Arc<dyn QueryTransport>, ingestion: Arc<dyn IngestionTransport>) -> Result<Self> {
        if query.destination() != ingestion.destination() {
            return Err(DeliveryProblem::DestinationChanged.error());
        }
        Ok(Self { read: ClickHouseReadStore::new(query)?, ingestion })
    }
}
impl BoundReadback for ClickHouseStore {
    fn readback(&self) -> &dyn AnalyticalReadStore {
        &self.read
    }
}
#[async_trait]
impl AnalyticalStore for ClickHouseStore {
    async fn dispatch(
        &self,
        _: &dyn RangeProof,
        _: &DeliveryAttempt,
        batch: Arc<dyn BatchUpload>,
    ) -> Result<Submission> {
        let table = batch.table().to_owned();
        self.ingestion.insert(&table, InsertData::Batch(batch)).await
    }
    async fn publish(&self, _: &dyn RangeProof, _: &DeliveryAttempt, _: &str, bytes: Vec<u8>) -> Result<()> {
        let catalog = self.read.catalog();
        self.ingestion.insert(catalog.publication().table(), InsertData::Control(bytes)).await.map(|_| ())
    }
    async fn table_columns(&self) -> Result<TableColumns> {
        crate::evidence::tables::columns(&self.read).await
    }
}

#[cfg(test)]
mod tests {
    use super::ClickHouseStore;
    use crate::{
        client::{InsertData, QueryRequest, QueryTransport},
        ingestion::IngestionTransport,
        response::QueryTable,
    };
    use async_trait::async_trait;
    use culprit_evidence::{
        analytical::{
            evidence::{
                FleetResourceQuery, IncidentCandidateSelection, IncidentDiscoveryRequest, PublishedResourceClock,
                PublishedResourceContent, PublishedResourceQuery, WindowPartsQuery,
            },
            read_store::{AnalyticalReadStore, MAX_READ_RESPONSE_BYTES},
            write_store::{AnalyticalStore, Submission, TableColumns, declared_columns},
        },
        delivery::contract::Contract,
    };
    use culprit_model::{Result, UtcInstant};
    use culprit_protocol::{IncidentDatabaseSelector, PublishedResourceRequest, WarehouseFleetRequest};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    mod missing_values;

    /// Counts the requests, and says what each expects wrongly.
    struct CountingQuery {
        requests: AtomicUsize,
        tables: TableColumns,
    }
    #[async_trait]
    impl QueryTransport for CountingQuery {
        fn native_reads_settled(&self) -> bool {
            true
        }
        fn destination(&self) -> &str {
            "clickhouse:fixture"
        }
        async fn query(&self, request: QueryRequest) -> Result<QueryTable> {
            self.requests.fetch_add(1, Ordering::SeqCst);
            let wrong = missing_values::wrongly_expected(&request, &self.tables);
            assert!(wrong.is_empty(), "{wrong:#?}\n{}", request.text);
            Ok(QueryTable { columns: request.columns, rows: Vec::new(), response_bytes: 2 })
        }
    }

    struct UnusedIngestion;
    #[async_trait]
    impl IngestionTransport for UnusedIngestion {
        fn destination(&self) -> &str {
            "clickhouse:fixture"
        }
        async fn insert(&self, _: &str, _: InsertData) -> Result<Submission> {
            panic!("discovery reads must not invoke ingestion")
        }
    }

    #[tokio::test]
    async fn clickhouse_store_forwards_discovery_reads_to_inner_read_store() {
        let tables = declared_columns(&crate::catalog::SchemaCatalog::new().unwrap());
        let query = Arc::new(CountingQuery { requests: AtomicUsize::new(0), tables });
        let store = ClickHouseStore::new(query.clone(), Arc::new(UnusedIngestion)).unwrap();
        assert!(store.native_reads_settled());
        let contract =
            Contract::new("pipe".into(), "shard".into(), store.destination().into(), store.catalog().digest().into())
                .unwrap();

        let resource_query = PublishedResourceQuery {
            selection: PublishedResourceRequest {
                as_of: "2026-11-22T12:00:00Z".into(),
                window: None,
                after: None,
                page_rows: 2,
            },
            recovery_store_id: "b".repeat(64),
            database: None,
            servers: vec![],
            clock: PublishedResourceClock::Acquisition,
            content: PublishedResourceContent::All,
            rules: culprit_evidence::analytical::test_support::reader_rules(),
        };
        let resources = store.resource_candidates(&contract, &resource_query, MAX_READ_RESPONSE_BYTES).await.unwrap();
        assert!(resources.rows.is_empty());
        let mut in_window = resource_query;
        in_window.database = Some(IncidentDatabaseSelector::from_key(&"a".repeat(64)).unwrap());
        in_window.selection.window = Some(culprit_protocol::PublishedResourceWindow {
            from: "2026-11-22T11:00:00Z".into(),
            until: "2026-11-22T12:00:00Z".into(),
        });
        let analyses = store.window_analyses(&contract, &in_window, MAX_READ_RESPONSE_BYTES).await.unwrap();
        assert!(analyses.rows.is_empty());
        let arrival = store.window_arrival(&contract, &in_window, MAX_READ_RESPONSE_BYTES).await.unwrap();
        assert!(arrival.rows.is_empty());
        let named = WindowPartsQuery {
            window: in_window,
            catalogs_as_of: vec![UtcInstant::parse("2026-11-22T11:30:00Z").unwrap()],
        };
        let parts = store.window_parts(&contract, &named, MAX_READ_RESPONSE_BYTES).await.unwrap();
        assert!(parts.rows.is_empty());

        let incident_query = IncidentDiscoveryRequest {
            selection: IncidentCandidateSelection::Around {
                database: IncidentDatabaseSelector::from_key(&"a".repeat(64)).unwrap(),
                from: "2026-11-22T11:00:00Z".into(),
                until: "2026-11-22T12:00:00Z".into(),
            },
            recorded_before: "2026-11-22T12:05:00Z".into(),
            after: None,
            page_rows: 4,
        };
        let incidents = store.incident_candidates(&contract, &incident_query, MAX_READ_RESPONSE_BYTES).await.unwrap();
        assert!(incidents.rows.is_empty());

        let fleet_query = FleetResourceQuery {
            selection: WarehouseFleetRequest::default(),
            recovery_store_id: "b".repeat(64),
            content: PublishedResourceContent::All,
            name: None,
            rules: culprit_evidence::analytical::test_support::reader_rules(),
        };
        let fleet = store.fleet_candidates(&contract, &fleet_query, MAX_READ_RESPONSE_BYTES).await.unwrap();
        assert!(fleet.rows.is_empty());

        assert_eq!(query.requests.load(Ordering::SeqCst), 6);
    }

    /// Answers with these rows, whatever the question.
    struct Shows(Vec<Vec<serde_json::Value>>);
    #[async_trait]
    impl QueryTransport for Shows {
        fn destination(&self) -> &str {
            "clickhouse:fixture"
        }
        async fn query(&self, request: QueryRequest) -> Result<QueryTable> {
            assert!(request.text.contains("'CulpritFindingsV1'"), "{}", request.text);
            Ok(QueryTable { columns: request.columns, rows: self.0.clone(), response_bytes: 2 })
        }
    }

    #[tokio::test]
    async fn a_table_and_a_column_that_the_warehouse_lacks_are_named() {
        let declared = declared_columns(&crate::catalog::SchemaCatalog::new().unwrap());
        let mut rows: Vec<Vec<serde_json::Value>> = declared
            .iter()
            .flat_map(|(table, columns)| {
                columns.iter().map(move |(name, kind)| [table, name, kind].map(|part| part.as_str().into()).to_vec())
            })
            .collect();
        let missing = async |rows: &Vec<Vec<serde_json::Value>>| {
            let store = ClickHouseStore::new(Arc::new(Shows(rows.clone())), Arc::new(UnusedIngestion)).unwrap();
            store.missing_columns().await.unwrap()
        };
        assert!(missing(&rows).await.is_empty());
        rows.retain(|row| row[0] != "CulpritFindingsV1" && row[1] != "DatabaseIdentified");
        rows.push(["CulpritPublishedRangesV1", "SomebodysOwnColumn", "Float64"].map(Into::into).to_vec());
        let lacking = ["CulpritFindingsV1", "CulpritPublishedRangesV1.DatabaseIdentified (Nullable(Bool))"];
        assert_eq!(missing(&rows).await, lacking);
        // Rows are read back as text, which doesn't show the type of a counter.
        let counter = rows.iter_mut().find(|row| row[2] == "Decimal(38, 0)").expect("a counter");
        counter[2] = "Float64".into();
        let changed = format!("{}.{} (Decimal(38, 0))", counter[0].as_str().unwrap(), counter[1].as_str().unwrap());
        let mut found = missing(&rows).await;
        found.retain(|column| !lacking.contains(&column.as_str()));
        assert_eq!(found, [changed]);
    }
}
