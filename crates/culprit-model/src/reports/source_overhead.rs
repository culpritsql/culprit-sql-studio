//! Portable explanation types for source-overhead and provider-acquisition reports.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Clone, Debug, Serialize, Deserialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct SourceNativeIntervalExplanation {
    pub summary: String,
    pub measurements: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct SourceConnectionExplanation {
    pub summary: String,
    pub observations: Vec<String>,
    pub limitations: Vec<String>,
}
