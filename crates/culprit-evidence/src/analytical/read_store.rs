//! Read-only native warehouse operations, shared by delivery proofs and captured-evidence investigation.
use super::{
    ProjectionCatalog,
    evidence::{FleetResourceQuery, IncidentDiscoveryRequest, PublishedResourceQuery, WindowPartsQuery},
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
    /// Return up to two distinct publication rows. Collapse identical transport retries before
    /// limiting the result so a conflicting publication cannot be hidden behind a retry.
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
    /// Which analyses answer the window of the request, the worst case first: `RangeId`, `Cases`, `Analyses`, `Unread`,
    /// `CasesUntil` and `CasesHere`. A hint about what to read, never evidence.
    async fn window_analyses(
        &self,
        _contract: &Contract,
        _request: &PublishedResourceQuery,
        _byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        Err(locate_error!(DeliveryProblem::UnsupportedSchema.error()))
    }
    /// How much of the window of the request has arrived, in one row: `Unanalyzed`, `Captures`, `Awaited`, the time of the
    /// newest data (or an empty text) and `History`. A hint that an answer can be incomplete, never evidence.
    async fn window_arrival(
        &self,
        _contract: &Contract,
        _request: &PublishedResourceQuery,
        _byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        Err(locate_error!(DeliveryProblem::UnsupportedSchema.error()))
    }
    /// The `RangeId` of each capture that an answer about the window can take besides the query histories, in the order in
    /// which they are worth reading, and one more than `MAX_WINDOW_PARTS` if there are more. A hint, never evidence.
    async fn window_parts(
        &self,
        _contract: &Contract,
        _request: &WindowPartsQuery,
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

/// A composed store exposes its existing reader. Every read, including optional discovery
/// and native worker settlement, uses that same reader's destination and catalog.
pub trait BoundReadback: Send + Sync {
    fn readback(&self) -> &dyn AnalyticalReadStore;
}

#[async_trait]
impl<T: BoundReadback> AnalyticalReadStore for T {
    fn native_reads_settled(&self) -> bool {
        self.readback().native_reads_settled()
    }
    fn destination(&self) -> &str {
        self.readback().destination()
    }
    fn catalog(&self) -> Arc<dyn ProjectionCatalog> {
        self.readback().catalog()
    }
    fn logical_values(&self, stream: TelemetryStream, row: &[Value]) -> Result<Map<String, Value>> {
        self.readback().logical_values(stream, row)
    }
    async fn audit_membership(&self, range: &dyn RangeProof, byte_limit: usize) -> Result<usize> {
        self.readback().audit_membership(range, byte_limit).await
    }
    async fn rows(
        &self,
        range: &dyn RangeProof,
        batch: &str,
        after: usize,
        until: usize,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        self.readback().rows(range, batch, after, until, byte_limit).await
    }
    async fn publication_rows(&self, range: &dyn RangeProof, byte_limit: usize) -> Result<AnalyticalReadPage> {
        self.readback().publication_rows(range, byte_limit).await
    }
    async fn resource_candidates(
        &self,
        contract: &Contract,
        request: &PublishedResourceQuery,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        self.readback().resource_candidates(contract, request, byte_limit).await
    }
    async fn window_analyses(
        &self,
        contract: &Contract,
        request: &PublishedResourceQuery,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        self.readback().window_analyses(contract, request, byte_limit).await
    }
    async fn window_arrival(
        &self,
        contract: &Contract,
        request: &PublishedResourceQuery,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        self.readback().window_arrival(contract, request, byte_limit).await
    }
    async fn window_parts(
        &self,
        contract: &Contract,
        request: &WindowPartsQuery,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        self.readback().window_parts(contract, request, byte_limit).await
    }
    async fn incident_candidates(
        &self,
        contract: &Contract,
        request: &IncidentDiscoveryRequest,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        self.readback().incident_candidates(contract, request, byte_limit).await
    }
    async fn fleet_candidates(
        &self,
        contract: &Contract,
        request: &FleetResourceQuery,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        self.readback().fleet_candidates(contract, request, byte_limit).await
    }
}
