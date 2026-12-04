//! Shared analytical preparation and proofs; destination crates own physical layouts and query dialects.
pub mod catalog;
mod mssql;
use mssql::database_counter_contexts;
pub mod envelope;
pub mod evidence;
pub mod indexes;
mod investigations;
mod page_target_contexts;
pub mod prepared;
pub mod projection;
pub mod publication;
pub mod query_helpers;
pub mod read_store;
pub mod receipts;
pub mod schema;
pub mod semantics;
mod worker_contexts;

use culprit_model::Result;
use culprit_protocol::TelemetryStream;
use schema::OutputColumn;
use serde_json::Value;

pub trait RowProjection: Send + Sync {
    fn from_logical(schema: schema::LogicalSchema) -> Result<Self>
    where
        Self: Sized;
    fn table(&self) -> &str;
    fn digest(&self) -> &str;
    fn columns(&self) -> &[OutputColumn];
    fn project(&self, source: &Value) -> Result<Vec<Value>>;
    fn encode(&self, values: &[Value]) -> Result<Vec<u8>>;
    fn returned_digest(&self, values: &[Value]) -> Result<[u8; 32]>;
    fn logical_values(&self, values: &[Value]) -> Result<serde_json::Map<String, Value>>;
}
pub trait ProjectionCatalog: Send + Sync {
    fn digest(&self) -> &str;
    fn schema(&self, stream: TelemetryStream) -> Result<&dyn RowProjection>;
    fn streams(&self) -> Vec<(TelemetryStream, &dyn RowProjection)>;
    fn publication(&self) -> &dyn RowProjection;
    fn publication_domain(
        &self,
    ) -> &dyn publication::PublicationDomain<
        culprit_core::telemetry::CollectionDescription,
        culprit_core::telemetry::ExportedRecord,
    > {
        &publication::LegacyPublication
    }
}

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
