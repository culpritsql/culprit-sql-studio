//! Fields shared by recorded storage reports and their owner interpretation.

use crate::SourceState;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct StorageField {
    pub key: String,
    pub label: String,
    pub value: Option<String>,
}

/// One original complete selected-database catalog census, never effective log capacity or host disk space.
#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct StorageFileSummary {
    pub database: String,
    pub source: String,
    pub source_state: SourceState,
    pub observed_at: Option<String>,
    pub native_database_id: Option<String>,
    pub data_file_count: Option<u32>,
    pub log_file_count: Option<u32>,
    pub other_file_count: Option<u32>,
    pub data_allocated_bytes: Option<String>,
    pub data_used_bytes: Option<String>,
    pub log_catalog_allocated_bytes: Option<String>,
    pub title: String,
    pub summary: String,
    pub fields: Vec<StorageField>,
    pub limitations: Vec<String>,
}
