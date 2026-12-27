//! What one recorded row says in the report about jobs.
use crate::JobEntryRow;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum JobEntryKind {
    State,
    RetainedRun,
    RetainedStep,
    AgentContext,
    ContinuousAggregate,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct JobEntry {
    pub kind: JobEntryKind,
    pub row: JobEntryRow,
}
