//! Job records explain native scheduler state without assigning a worker, SQL execution or incident cause.
use crate::{Metric, SourceOutcome, telemetry::NativeReadContext};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
mod executions;
pub use executions::{
    JobAcquisitionReference, JobExecution, JobExecutionAssessment, JobExecutionDiagnostics, JobExecutionEvent,
    JobExecutionIdentity, JobExecutionKind, JobExecutionLabel, JobExecutionLabelOrigin, JobExecutionPlacement,
    JobExecutionProjection, JobExecutionReference, JobExecutionSourceCoverage, JobExecutionStatus, JobExecutionTime,
    MAX_JOB_EXECUTION_ENTRIES, MAX_JOB_EXECUTION_RECORDS, MAX_JOB_EXECUTION_SOURCES,
};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum JobEntryKind {
    State,
    RetainedRun,
    RetainedStep,
    AgentContext,
    ContinuousAggregate,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct JobEntry {
    pub kind: JobEntryKind,
    pub row: culprit_model::JobEntryRow,
}

impl JobEntry {
    pub(crate) fn from_observation(
        observation: &crate::Observation,
        kind: JobEntryKind,
        job_id: Option<String>,
        entry: culprit_model::SectionEntry,
        metrics: Vec<Metric>,
    ) -> culprit_model::Result<Self> {
        Ok(Self {
            kind,
            row: culprit_model::JobEntryRow {
                source: culprit_model::SourceId::parse(observation.source.as_str())?,
                observation_key: observation.key.clone(),
                job_id,
                state: None,
                occurred_at: None,
                entry,
                metrics,
            },
        })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct JobsReport {
    pub context: NativeReadContext,
    pub sources: Vec<SourceOutcome>,
    pub read_complete: bool,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub entries_limited: bool,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<JobEntry>,
    pub executions: JobExecutionProjection,
}
