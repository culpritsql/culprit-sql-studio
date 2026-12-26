//! Selected native records, not a complete execution count or a binding to today's job definition/SQL worker.

use culprit_model::reports::jobs::{self as jobs, UtcRun};
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use ts_rs::TS;

pub type JobExecution = jobs::JobExecution<JobExecutionIdentity, JobExecutionTime, JobExecutionDiagnostics>;
pub type JobExecutionProjection =
    jobs::JobExecutionProjection<JobExecutionIdentity, JobExecutionTime, JobExecutionDiagnostics>;
pub type JobExecutionReference = jobs::JobExecutionReference<JobExecutionIdentity>;
pub type JobExecutionEvent = jobs::JobExecutionEvent<JobExecutionIdentity>;

culprit_knowledge_roster::engine_runs! {
    identity:
    /// The run that a scheduler's record stands for. Its fields already say whose record it is.
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(untagged)]
    #[ts(export)]
    pub enum JobExecutionIdentity
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum JobExecutionTime {
    Utc {
        started_at: String,
        reported_until: Option<String>,
    },
    #[serde(untagged)]
    Engine(EngineRunTime),
}

culprit_knowledge_roster::engine_runs! {
    time in JobExecutionTime:
    /// The clock of a scheduler that doesn't record its runs in UTC. Its fields already say whose clock it is.
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(untagged)]
    pub enum EngineRunTime
}

impl From<UtcRun> for JobExecutionTime {
    fn from(run: UtcRun) -> Self {
        Self::Utc { started_at: run.started_at, reported_until: run.reported_until }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum JobExecutionDiagnostics {
    Unavailable,
    #[serde(untagged)]
    Engine(EngineRunDiagnostics),
}

culprit_knowledge_roster::engine_runs! {
    diagnostics in JobExecutionDiagnostics:
    /// What the server itself said when a run ended. Its fields already say whose words they are.
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(untagged)]
    pub enum EngineRunDiagnostics
}

impl<Own: Into<JobExecutionDiagnostics>> From<Option<Own>> for JobExecutionDiagnostics {
    fn from(said: Option<Own>) -> Self {
        said.map_or(Self::Unavailable, Into::into)
    }
}

/// A scheduler that never records how a run ended.
impl From<Infallible> for JobExecutionDiagnostics {
    fn from(never: Infallible) -> Self {
        match never {}
    }
}
