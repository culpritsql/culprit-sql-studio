//! Replication explanations reference original native points; neither queue sizes nor timings establish a SQL owner.
use crate::{MeasurementScope, SourceOutcome, telemetry::*};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use culprit_check_kit::replication::{
    ReplicationCondition, ReplicationEntry, ReplicationField, ReplicationFieldGroup, ReplicationReference,
};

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
