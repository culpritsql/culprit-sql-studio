//! Shared analytical preparation and proofs; destination crates own physical layouts and query dialects.
pub mod answer;
pub mod arrivals;
pub mod catalog;
pub mod envelope;
pub mod evidence;
pub mod indexes;
pub mod payloads;
pub mod prepared;
pub mod projection;
pub mod publication;
pub mod query_helpers;
pub mod ranked_answers;
pub mod read_store;
pub mod receipts;
pub mod schema;
pub mod semantics;
pub mod source_rhythm;
pub mod write_store;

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
    /// As the store's table has it.
    fn column_type(&self, column: &OutputColumn) -> String;
    /// The columns of this table that the warehouse fills itself, with their types. They are part of no row that is sent
    /// or compared.
    fn filled_by_the_warehouse(&self) -> &[(&'static str, &'static str)];
    fn project(&self, source: &schema::ProjectedRow) -> Result<Vec<Value>>;
    fn encode(&self, values: &[Value]) -> Result<Vec<u8>>;
    fn returned_digest(&self, values: &[Value]) -> Result<[u8; 32]>;
    fn logical_values(&self, values: &[Value]) -> Result<serde_json::Map<String, Value>>;
}
pub trait ProjectionCatalog: Send + Sync {
    fn digest(&self) -> &str;
    fn schema(&self, stream: TelemetryStream) -> Result<&dyn RowProjection>;
    fn streams(&self) -> Vec<(TelemetryStream, &dyn RowProjection)>;
    fn publication(&self) -> &dyn RowProjection;
}

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
