//! ADX composes one analytical lifecycle with Kusto readback and a selected ingestion transport.
use crate::{
    client::QueryTransport,
    control::AdxPublication,
    evidence::AdxReadStore,
    ingestion::{IngestionBatch, IngestionTransport},
};
use async_trait::async_trait;
use culprit_evidence::analytical::{
    read_store::{AnalyticalReadStore, BoundReadback},
    write_store::{AnalyticalStore, BatchUpload, DeliveryAttempt, Submission, TableColumns},
};
use culprit_evidence::delivery::recovery::RangeProof;
use culprit_model::Result;
use std::sync::Arc;

pub struct AdxStore {
    read: AdxReadStore,
    ingestion: Arc<dyn IngestionTransport>,
    control: AdxPublication,
}
impl AdxStore {
    pub fn new(query: Arc<dyn QueryTransport>, ingestion: Arc<dyn IngestionTransport>) -> Result<Self> {
        let read = AdxReadStore::new(query)?;
        Ok(Self { control: AdxPublication::new(read.schema_catalog(), ingestion.clone()), ingestion, read })
    }
}
impl BoundReadback for AdxStore {
    fn readback(&self) -> &dyn AnalyticalReadStore {
        &self.read
    }
}
#[async_trait]
impl AnalyticalStore for AdxStore {
    async fn dispatch(
        &self,
        range: &dyn RangeProof,
        attempt: &DeliveryAttempt,
        batch: Arc<dyn BatchUpload>,
    ) -> Result<Submission> {
        self.ingestion.submit(Arc::new(IngestionBatch::encoded(range, attempt, batch)?)).await?;
        Ok(Submission::Accepted)
    }
    async fn publish(&self, range: &dyn RangeProof, attempt: &DeliveryAttempt, id: &str, bytes: Vec<u8>) -> Result<()> {
        self.control.publish(range, attempt, id, bytes).await
    }
    async fn table_columns(&self) -> Result<TableColumns> {
        crate::evidence::tables::columns(&self.read).await
    }
}

#[cfg(test)]
mod tests {
    use super::AdxStore;
    use crate::{
        client::{QueryRequest, QueryTransport},
        ingestion::{IngestionBatch, IngestionTransport},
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
            write_store::{AnalyticalStore, declared_columns},
        },
        delivery::contract::Contract,
    };
    use culprit_model::{Result, UtcInstant};
    use culprit_protocol::{IncidentDatabaseSelector, PublishedResourceRequest, WarehouseFleetRequest};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    struct CountingQuery(AtomicUsize);
    #[async_trait]
    impl QueryTransport for CountingQuery {
        fn native_reads_settled(&self) -> bool {
            true
        }
        fn destination(&self) -> &str {
            "adx:fixture"
        }
        async fn query(&self, request: QueryRequest) -> Result<QueryTable> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(QueryTable { columns: request.columns, rows: Vec::new(), response_bytes: 2 })
        }
    }

    struct UnusedIngestion;
    #[async_trait]
    impl IngestionTransport for UnusedIngestion {
        async fn submit(&self, _: Arc<IngestionBatch>) -> Result<()> {
            panic!("discovery reads must not invoke ingestion")
        }
    }

    #[tokio::test]
    async fn adx_store_forwards_discovery_reads_to_inner_read_store() {
        let query = Arc::new(CountingQuery(AtomicUsize::new(0)));
        let store = AdxStore::new(query.clone(), Arc::new(UnusedIngestion)).unwrap();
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

        assert_eq!(query.0.load(Ordering::SeqCst), 6);
    }

    /// Answers with these rows, whatever the question.
    struct Shows(Vec<Vec<serde_json::Value>>);
    #[async_trait]
    impl QueryTransport for Shows {
        fn destination(&self) -> &str {
            "adx:fixture"
        }
        async fn query(&self, request: QueryRequest) -> Result<QueryTable> {
            request.encode("fixture", "id").expect("a query within the limits");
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
            let store = AdxStore::new(Arc::new(Shows(rows.clone())), Arc::new(UnusedIngestion)).unwrap();
            store.missing_columns().await.unwrap()
        };
        assert!(missing(&rows).await.is_empty());
        rows.retain(|row| row[0] != "CulpritFindingsV1" && row[1] != "DatabaseIdentified");
        rows.push(["CulpritPublishedRangesV1", "SomebodysOwnColumn", "real"].map(Into::into).to_vec());
        let lacking = ["CulpritFindingsV1", "CulpritPublishedRangesV1.DatabaseIdentified (bool)"];
        assert_eq!(missing(&rows).await, lacking);
        // Rows are read back as text, which doesn't show the type of a counter.
        let counter = rows.iter_mut().find(|row| row[2] == "decimal").expect("a counter");
        counter[2] = "real".into();
        let changed = format!("{}.{} (decimal)", counter[0].as_str().unwrap(), counter[1].as_str().unwrap());
        let mut found = missing(&rows).await;
        found.retain(|column| !lacking.contains(&column.as_str()));
        assert_eq!(found, [changed]);
    }
}
