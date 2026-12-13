//! Native operation progress remains separate from incident causality, completion and resource ownership.

use crate::NativeReadContext;
use culprit_model::i18n::ReportText;
use culprit_model::{
    ActivityKey,
    identity::{FocusedRequestBinding, FocusedRequestMembership, NativeIdentity},
};
use culprit_model::{Metric, coverage::SourceState};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct MaintenanceProgressEntry<Command, Wait> {
    pub observation_key: String,
    pub actor: ActivityKey,
    pub database_oid: String,
    pub relation: Option<NativeIdentity>,
    pub index: Option<NativeIdentity>,
    pub command: Command,
    pub phase: String,
    pub wait: Option<Wait>,
    pub title: String,
    pub explanation: ReportText,
    pub metrics: Vec<Metric>,
    pub investigation: ReportText,
    pub verify: ReportText,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct MaintenanceProgressReport<Command, Wait> {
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
    pub entries: Vec<MaintenanceProgressEntry<Command, Wait>>,
}
