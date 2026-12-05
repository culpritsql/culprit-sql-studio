//! Replication explanations reference original native points; neither queue sizes nor timings establish a SQL owner.
use crate::{MeasurementScope, SourceOutcome, t, telemetry::*};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct ReplicationReference {
    pub source: String,
    pub observation_key: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub use culprit_check_kit::replication::{ReplicationCondition, ReplicationField, ReplicationFieldGroup};

#[derive(crate::EngineOwners)]
pub struct ReplicationEntry {
    pub reference: ReplicationReference,
    pub scope: MeasurementScope,
    pub conditions: Vec<ReplicationCondition>,
    pub title: String,
    pub explanation: String,
    pub fields: Vec<ReplicationField>,
    pub groups: Vec<ReplicationFieldGroup>,
    pub session: Option<NativeActivityIdentity>,
    pub unresolved_session_id: Option<String>,
    pub investigation: String,
    pub verify: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct ReplicationReport {
    pub context: ObservationReadContext,
    pub sources: Vec<SourceOutcome>,
    pub read_complete: bool,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub state_rows: u32,
    pub presented_rows: u32,
    pub entries_limited: bool,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<ReplicationEntry>,
}
