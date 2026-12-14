//! One request's native counters remain observations, separate from delay, resource limits and incident causality.
use crate::NativeReadContext;
use culprit_model::i18n::ReportText;
use culprit_model::identity::{FocusedRequestBinding, FocusedRequestMembership};
use culprit_model::plan::DefinitionPayload;
use culprit_model::{ActivityKey, ActivityScopeBasis, Metric, NativeIdentity, SourceState};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CurrentRequestWorkEntry {
    pub observation_key: String,
    pub observed_at: String,
    pub actor: ActivityKey,
    pub database: String,
    pub scope: ActivityScopeBasis,
    pub statement_identity: NativeIdentity,
    pub statement: DefinitionPayload,
    pub title: String,
    pub explanation: ReportText,
    pub metrics: Vec<Metric>,
    pub investigation: ReportText,
    pub verify: ReportText,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CurrentRequestWorkReport {
    pub source: String,
    pub context: NativeReadContext,
    pub source_state: SourceState,
    pub source_reason: Option<ReportText>,
    pub read_complete: bool,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub binding: FocusedRequestBinding,
    pub membership: FocusedRequestMembership,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<ReportText>,
    pub entries: Vec<CurrentRequestWorkEntry>,
}
