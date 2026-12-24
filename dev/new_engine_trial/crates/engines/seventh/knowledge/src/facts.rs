//! What the trial engine's one read says.

use culprit_model::{EngineOwners, MeasurementScope};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, EngineOwners, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum SeventhFact {
    /// The path is shown everywhere. The sampled value comes from a customer's table.
    CacheFile { path: String, sampled_value: String },
}

impl SeventhFact {
    pub fn singleton_envelope(&self) -> (&'static str, MeasurementScope) {
        (crate::CACHE_FILE, MeasurementScope::Database)
    }
}
