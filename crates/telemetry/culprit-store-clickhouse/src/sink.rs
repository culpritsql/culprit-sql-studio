//! The writer composes the same readback adapter with an explicit ingestion capability.
use crate::{
    client::{InsertData, QueryTransport},
    evidence::ClickHouseReadStore,
    ingestion::IngestionTransport,
};
use async_trait::async_trait;
use culprit_evidence::analytical::ProjectionCatalog;
use culprit_evidence::analytical::evidence::{FleetResourceQuery, IncidentDiscoveryRequest, PublishedResourceQuery};
use culprit_evidence::analytical::read_store::AnalyticalReadPage;
use culprit_evidence::analytical::read_store::AnalyticalReadStore;
use culprit_evidence::analytical::write_store::AnalyticalStore;
use culprit_evidence::analytical::write_store::BatchUpload;
use culprit_evidence::analytical::write_store::DeliveryAttempt;
use culprit_evidence::analytical::write_store::Submission;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::recovery::RangeProof;
use culprit_model::{Result, error_detail::DeliveryProblem};
use serde_json::Value;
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
#[async_trait]
impl AnalyticalReadStore for ClickHouseStore {
    fn destination(&self) -> &str {
        self.read.destination()
    }
    fn catalog(&self) -> Arc<dyn ProjectionCatalog> {
        self.read.catalog()
    }
    fn logical_values(
        &self,
        stream: culprit_protocol::TelemetryStream,
        row: &[Value],
    ) -> Result<serde_json::Map<String, Value>> {
        self.read.logical_values(stream, row)
    }
    async fn audit_membership(&self, range: &dyn RangeProof, byte_limit: usize) -> Result<usize> {
        self.read.audit_membership(range, byte_limit).await
    }
    async fn rows(
        &self,
        range: &dyn RangeProof,
        batch: &str,
        after: usize,
        until: usize,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        self.read.rows(range, batch, after, until, byte_limit).await
    }
    async fn publication_rows(&self, range: &dyn RangeProof, byte_limit: usize) -> Result<AnalyticalReadPage> {
        self.read.publication_rows(range, byte_limit).await
    }
    async fn resource_candidates(
        &self,
        contract: &Contract,
        request: &PublishedResourceQuery,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        self.read.resource_candidates(contract, request, byte_limit).await
    }
    async fn incident_candidates(
        &self,
        contract: &Contract,
        request: &IncidentDiscoveryRequest,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        self.read.incident_candidates(contract, request, byte_limit).await
    }
    async fn fleet_candidates(
        &self,
        contract: &Contract,
        request: &FleetResourceQuery,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        self.read.fleet_candidates(contract, request, byte_limit).await
    }
}
#[async_trait]
impl AnalyticalStore for ClickHouseStore {
    fn polling_mode(&self) -> &'static str {
        "clickhouse-readback-v1"
    }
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
        match self.ingestion.insert(catalog.publication().table(), InsertData::Control(bytes)).await? {
            Submission::Accepted | Submission::Unknown => Ok(()),
            Submission::Rejected => Err(DeliveryProblem::Transport.error()),
        }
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
                PublishedResourceContent, PublishedResourceQuery,
            },
            read_store::{AnalyticalReadStore, MAX_READ_RESPONSE_BYTES},
            write_store::Submission,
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
        fn destination(&self) -> &str {
            "clickhouse:fixture"
        }
        async fn query(&self, request: QueryRequest) -> Result<QueryTable> {
            self.0.fetch_add(1, Ordering::SeqCst);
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
        let query = Arc::new(CountingQuery(AtomicUsize::new(0)));
        let store = ClickHouseStore::new(query.clone(), Arc::new(UnusedIngestion)).unwrap();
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

        assert_eq!(query.0.load(Ordering::SeqCst), 3);
    }
}
