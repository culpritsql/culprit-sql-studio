//! Replication explanations reference original native points; neither queue sizes nor timings establish a SQL owner.

use culprit_model::coverage::SourceOutcome;
use culprit_protocol::ObservationReadContext;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use culprit_check_kit::replication::ReplicationEntry;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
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
