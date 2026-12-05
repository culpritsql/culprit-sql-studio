//! The writer composes the same readback adapter with an explicit ingestion capability.
use crate::{
    client::{InsertData, QueryTransport},
    evidence::ClickHouseReadStore,
    ingestion::IngestionTransport,
};
use async_trait::async_trait;
use culprit_evidence::analytical::ProjectionCatalog;
use culprit_evidence::analytical::read_store::AnalyticalReadPage;
use culprit_evidence::analytical::read_store::AnalyticalReadStore;
use culprit_evidence::analytical::write_store::AnalyticalStore;
use culprit_evidence::analytical::write_store::BatchUpload;
use culprit_evidence::analytical::write_store::DeliveryAttempt;
use culprit_evidence::analytical::write_store::Submission;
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
