//! Native operation progress remains separate from incident causality, completion and resource ownership.

use culprit_postgres_knowledge::{
    family::maintenance_command::MaintenanceCommand, maintenance_progress::PostgresIndexBuildWait,
};

use culprit_model::i18n::ReportText;
use culprit_model::{
    ActivityKey,
    identity::{FocusedRequestBinding, FocusedRequestMembership, NativeIdentity},
};
use culprit_model::{Metric, coverage::SourceState};
use culprit_protocol::NativeReadContext;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct MaintenanceProgressEntry {
    pub observation_key: String,
    pub actor: ActivityKey,
    pub database_oid: String,
    pub relation: Option<NativeIdentity>,
    pub index: Option<NativeIdentity>,
    pub command: MaintenanceCommand,
    pub phase: String,
    pub wait: Option<PostgresIndexBuildWait>,
    pub title: String,
    pub explanation: ReportText,
    pub metrics: Vec<Metric>,
    pub investigation: ReportText,
    pub verify: ReportText,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct MaintenanceProgressReport {
    pub source: String,
    pub context: NativeReadContext,
    pub source_state: SourceState,
    pub source_reason: Option<ReportText>,
    pub read_complete: bool,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub binding: FocusedRequestBinding,
    pub membership: FocusedRequestMembership,
    pub title: ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<MaintenanceProgressEntry>,
}
