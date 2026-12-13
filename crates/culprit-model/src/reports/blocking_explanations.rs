//! Portable explanation entries for metadata-queue and output-retention blocking reports.

use crate::i18n::ReportText;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct MetadataQueueExplanation {
    pub key: String,
    pub victim_summary: ReportText,
    pub mechanism: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct OutputBlockingExplanation {
    pub key: String,
    pub victim_summary: ReportText,
    pub mechanism: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
}
