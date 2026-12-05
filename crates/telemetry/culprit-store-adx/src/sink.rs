//! ADX composes one analytical lifecycle with Kusto readback and a selected ingestion transport.
use crate::{
    client::QueryTransport,
    control::AdxPublication,
    evidence::AdxReadStore,
    ingestion::{IngestionBatch, IngestionTransport},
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
use culprit_model::Result;
use serde_json::Value;
use std::sync::Arc;

pub struct AdxStore {
    read: AdxReadStore,
    ingestion: Arc<dyn IngestionTransport>,
    control: AdxPublication,
}
impl AdxStore {
    pub fn new(query: Arc<dyn QueryTransport>, ingestion: Arc<dyn IngestionTransport>) -> Result<Self> {
        let read = AdxReadStore::new(query.clone())?;
        Ok(Self { control: AdxPublication::new(read.schema_catalog(), ingestion.clone()), ingestion, read })
    }
}
#[async_trait]
impl AnalyticalReadStore for AdxStore {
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
impl AnalyticalStore for AdxStore {
    fn polling_mode(&self) -> &'static str {
        "adx-readback-v2"
    }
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
