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
    write_store::{AnalyticalStore, BatchUpload, DeliveryAttempt, Submission},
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
                PublishedResourceContent, PublishedResourceQuery,
            },
            read_store::{AnalyticalReadStore, MAX_READ_RESPONSE_BYTES},
        },
        delivery::contract::Contract,
    };
    use culprit_model::Result;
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
            clock: PublishedResourceClock::Acquisition,
            content: PublishedResourceContent::All,
        };
        let resources = store.resource_candidates(&contract, &resource_query, MAX_READ_RESPONSE_BYTES).await.unwrap();
        assert!(resources.rows.is_empty());
        let mut in_window = resource_query;
        in_window.database = Some(IncidentDatabaseSelector::from_key(&"a".repeat(64)).unwrap());
        in_window.selection.window = Some(culprit_protocol::PublishedResourceWindow {
            from: "2026-11-22T11:00:00Z".into(),
            until: "2026-11-22T12:00:00Z".into(),
        });
        let unanalyzed = store.unanalyzed_intervals(&contract, &in_window, MAX_READ_RESPONSE_BYTES).await.unwrap();
        assert!(unanalyzed.rows.is_empty());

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

        let fleet_query =
            FleetResourceQuery { selection: WarehouseFleetRequest::default(), recovery_store_id: "b".repeat(64) };
        let fleet = store.fleet_candidates(&contract, &fleet_query, MAX_READ_RESPONSE_BYTES).await.unwrap();
        assert!(fleet.rows.is_empty());

        assert_eq!(query.0.load(Ordering::SeqCst), 4);
    }
}
