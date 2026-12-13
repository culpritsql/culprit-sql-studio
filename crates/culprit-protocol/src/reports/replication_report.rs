//! Replication explanations reference original native points; neither queue sizes nor timings establish a SQL owner.

use crate::ObservationReadContext;
use culprit_model::coverage::SourceOutcome;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use culprit_model::replication::ReplicationEntry;

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ReplicationReport {
    pub context: ObservationReadContext,
    pub sources: Vec<SourceOutcome>,
    pub read_complete: bool,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub state_rows: u32,
    pub presented_rows: u32,
    pub entries_limited: bool,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<ReplicationEntry>,
}
