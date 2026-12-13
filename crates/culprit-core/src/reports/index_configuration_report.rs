//! Native persisted configuration is informational and keeps every partition as its own observed row.
use crate::telemetry::SnapshotDataset;
use culprit_model::coverage::SourceState;
use culprit_protocol::NativeReadContext;
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_mssql::catalog::indexes::configuration_report::{
    IndexConfigurationEntry, IndexConfigurationField, PartitionConfigurationEntry,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct IndexConfigurationReport {
    /// Unknown for an explicit withdrawn original; a current scan never supplies its missing scope.
    pub dataset: Option<SnapshotDataset>,
    /// Authenticated originals retain this context independently of the current scan. Ordinary scan fields have none.
    pub context: Option<NativeReadContext>,
    pub title: String,
    pub summary: String,
    pub qualification: String,
    pub source_state: Option<SourceState>,
    pub source_reason: Option<String>,
    pub read_complete: Option<bool>,
    pub native_rows: Option<u32>,
    pub observed_rows: u32,
    pub presented_rows: u32,
    pub entries_limited: bool,
    pub entries: Vec<IndexConfigurationEntry>,
    pub limitations: Vec<String>,
}
