//! SQL Server page reads records shared by interpretation and presentation.
use culprit_model::Metric;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PageServerReadExplanation {
    pub availability: PageServerReadAvailability,
    pub title: String,
    pub summary: String,
    pub metrics: Vec<Metric>,
    pub limitations: Vec<String>,
    pub investigate: String,
    pub verify: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub enum PageServerReadAvailability {
    Available,
    NotApplicable,
    /// The native profile is Hyperscale, but the required fields were not positively visible.
    Unavailable,
    #[default]
    Unknown,
}
