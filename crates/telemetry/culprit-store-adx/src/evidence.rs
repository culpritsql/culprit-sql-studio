//! Read-only Kusto access to explicitly selected, independently verified capture evidence.
use crate::{catalog::SchemaCatalog, client::QueryTransport, receipts::AdxReadback};
use async_trait::async_trait;
use culprit_evidence::analytical::ProjectionCatalog;
use culprit_evidence::analytical::evidence::EvidenceReader;
use culprit_evidence::analytical::evidence::{
    FleetResourceQuery, IncidentDiscoveryRequest, PublishedResourceQuery, WindowPartsQuery,
};
use culprit_evidence::analytical::indexes::ProjectionIndexes;
use culprit_evidence::analytical::read_store::AnalyticalReadPage;
use culprit_evidence::analytical::read_store::AnalyticalReadStore;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::recovery::RangeProof;
use culprit_model::Result;
use culprit_protocol::TelemetryStream;
use serde_json::{Map, Value, json};
use std::{collections::BTreeMap, sync::Arc};

// Raw publication rows keep the signed source as a JSON string. Decode only
// the discriminator for discovery and return the original string for verification.
const OBSERVATION_KIND: &str = "tostring(parse_json(SourceDescription).observation.kind)";

pub struct AdxReadStore {
    query: Arc<dyn QueryTransport>,
    catalog: Arc<SchemaCatalog>,
    readback: AdxReadback,
}
impl AdxReadStore {
    pub fn new(query: Arc<dyn QueryTransport>) -> Result<Self> {
        let catalog = Arc::new(SchemaCatalog::new()?);
        Ok(Self { readback: AdxReadback::new(query.clone(), catalog.clone()), query, catalog })
    }
    #[cfg(feature = "write")]
    pub(crate) fn schema_catalog(&self) -> Arc<SchemaCatalog> {
        self.catalog.clone()
    }
}

pub fn new(query: Arc<dyn QueryTransport>, indexes: Arc<ProjectionIndexes>) -> Result<EvidenceReader> {
    Ok(EvidenceReader::new(Arc::new(AdxReadStore::new(query)?), indexes))
}

/// Adds a parameter for the asked database and for each of its servers, and names them. Without a database there are none.
fn databases(request: &PublishedResourceQuery, parameters: &mut BTreeMap<String, Value>) -> Vec<String> {
    let named = request.selectors().enumerate().map(|(at, selector)| {
        let name = if at == 0 { "pDatabase".to_owned() } else { format!("pServer{at}") };
        parameters.insert(name.clone(), json!(selector.key()));
        name
    });
    named.collect()
}

#[async_trait]
impl AnalyticalReadStore for AdxReadStore {
    fn native_reads_settled(&self) -> bool {
        self.query.native_reads_settled()
    }
    fn destination(&self) -> &str {
        self.query.destination()
    }
    fn catalog(&self) -> Arc<dyn ProjectionCatalog> {
        self.catalog.clone()
    }
    fn logical_values(&self, stream: TelemetryStream, row: &[Value]) -> Result<Map<String, Value>> {
        self.catalog.get(stream)?.logical_values(row)
    }
    async fn resource_candidates(
        &self,
        contract: &Contract,
        request: &PublishedResourceQuery,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        resources::read(self, contract, request, byte_limit).await
    }
    async fn window_analyses(
        &self,
        contract: &Contract,
        request: &PublishedResourceQuery,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        window_analyses::read(self, contract, request, byte_limit).await
    }
    async fn window_arrival(
        &self,
        contract: &Contract,
        request: &PublishedResourceQuery,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        window_arrival::read(self, contract, request, byte_limit).await
    }
    async fn window_parts(
        &self,
        contract: &Contract,
        request: &WindowPartsQuery,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        window_parts::read(self, contract, request, byte_limit).await
    }
    async fn incident_candidates(
        &self,
        contract: &Contract,
        request: &IncidentDiscoveryRequest,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        incidents::read(self, contract, request, byte_limit).await
    }
    async fn fleet_candidates(
        &self,
        contract: &Contract,
        request: &FleetResourceQuery,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        fleet::read(self, contract, request, byte_limit).await
    }
    async fn audit_membership(&self, range: &dyn RangeProof, byte_limit: usize) -> Result<usize> {
        self.readback.audit_membership(range, byte_limit).await
    }
    async fn rows(
        &self,
        range: &dyn RangeProof,
        batch: &str,
        after: usize,
        until: usize,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        self.readback.rows(range, batch, after, until, byte_limit).await
    }
    async fn publication_rows(&self, range: &dyn RangeProof, byte_limit: usize) -> Result<AnalyticalReadPage> {
        crate::control::read_rows(self.catalog.as_ref(), self.query.as_ref(), range, byte_limit).await
    }
}

mod cursor;
mod fleet;
mod incidents;
mod resources;
#[cfg(feature = "write")]
pub(crate) mod tables;
mod warnings;
mod window_analyses;
mod window_arrival;
mod window_parts;

#[cfg(test)]
mod tests {
    use crate::catalog::SchemaCatalog;
    use culprit_evidence::analytical::{envelope::Envelope, test_support::FixtureRecovery};
    use culprit_evidence::delivery::recovery::reopen;

    #[tokio::test]
    async fn physical_reader_accepts_a_typed_original_without_native_capture_types() {
        let catalog = SchemaCatalog::new().unwrap();
        let recovery = FixtureRecovery::new("fixture:test", &catalog).unwrap();
        let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
        let batch = &range.manifest().batches[0];
        let schema = catalog.get(batch.stream).unwrap();
        let envelope = Envelope::committed(&range, &batch.batch_id).unwrap();
        let input = envelope.input(1, &recovery.row).unwrap();
        let projected = schema.project(&input).unwrap();
        let ordinal = schema.columns().iter().position(|column| column.name == "RowOrdinal").unwrap();
        assert_eq!(projected[ordinal], serde_json::json!(1));
        assert!(envelope.input(2, &recovery.row).is_err());
    }
}
