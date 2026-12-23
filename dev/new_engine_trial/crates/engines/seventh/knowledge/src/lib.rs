//! One read and one fact with a customer's value in it.

use culprit_check_kit::engine_policy::EngineAnalysisPolicy;
use culprit_model::{EngineOwners, MeasurementScope, catalog_key, coverage::Source};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use culprit_seventh_portable::ID;

pub const CACHE_FILE: &str = "seventh-cache-file";
pub const SOURCES: &[Source] =
    &[Source { name: CACHE_FILE, reads: catalog_key!("provider.sqlite.source.wal_file"), delivers: &[] }];
pub static ANALYSIS_POLICY: EngineAnalysisPolicy =
    EngineAnalysisPolicy::default_for(culprit_seventh_portable::PROFILE.id);

#[derive(Serialize, Deserialize, TS, EngineOwners, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum SeventhFact {
    /// The path is shown everywhere. The sampled value comes from a customer's table.
    CacheFile { path: String, sampled_value: String },
}

impl SeventhFact {
    pub fn singleton_envelope(&self) -> (&'static str, MeasurementScope) {
        (CACHE_FILE, MeasurementScope::Database)
    }
}
