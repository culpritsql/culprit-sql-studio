//! Read-only native warehouse operations, shared by delivery proofs and captured-evidence investigation.
use super::{
    ProjectionCatalog,
    evidence::{FleetResourceQuery, IncidentDiscoveryRequest, PublishedResourceQuery},
};
use crate::delivery::{contract::Contract, recovery::RangeProof};
use async_trait::async_trait;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::TelemetryStream;
use serde_json::{Map, Value};
use std::sync::Arc;

pub const MAX_READ_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

pub struct AnalyticalReadPage {
    pub rows: Vec<Vec<Value>>,
    /// Complete native response body, including metadata and completion frames.
    pub response_bytes: usize,
}

#[async_trait]
pub trait AnalyticalReadStore: Send + Sync {
    /// Once the owner has stopped dispatch, can it retire this revision's native query resources?
    /// An implementation without a settlement signal remains pinned after cancellation.
    fn native_reads_settled(&self) -> bool {
        false
    }
    fn destination(&self) -> &str;
    fn catalog(&self) -> Arc<dyn ProjectionCatalog>;
    /// Restore logical nulls, timestamp units and JSON containers using the native physical schema.
    fn logical_values(&self, stream: TelemetryStream, row: &[Value]) -> Result<Map<String, Value>>;
    async fn audit_membership(&self, range: &dyn RangeProof, byte_limit: usize) -> Result<usize>;
    async fn rows(
        &self,
        range: &dyn RangeProof,
        batch_id: &str,
        after: usize,
        until: usize,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage>;
    async fn publication_rows(&self, range: &dyn RangeProof, byte_limit: usize) -> Result<AnalyticalReadPage>;
    /// Optional source-free publication discovery. The common reader authenticates each selected original separately.
    async fn resource_candidates(
        &self,
        _contract: &Contract,
        _request: &PublishedResourceQuery,
        _byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        Err(locate_error!(DeliveryProblem::UnsupportedSchema.error()))
    }
    /// Optional discovery capability. Rows are hints until the existing capture proof reader authenticates them.
    async fn incident_candidates(
        &self,
        _contract: &Contract,
        _request: &IncidentDiscoveryRequest,
        _byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        Err(locate_error!(DeliveryProblem::UnsupportedSchema.error()))
    }
    /// Optional per-resource fleet discovery. Each returned publication row is authenticated independently.
    async fn fleet_candidates(
        &self,
        _contract: &Contract,
        _request: &FleetResourceQuery,
        _byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        Err(locate_error!(DeliveryProblem::UnsupportedSchema.error()))
    }
}
