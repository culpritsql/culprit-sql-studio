//! Job records explain native scheduler state without assigning a worker, SQL execution or incident cause.
use culprit_model::{Metric, coverage::SourceOutcome, i18n::ReportText};
use culprit_protocol::NativeReadContext;
use serde::{Deserialize, Serialize};
use ts_rs::TS;
mod executions;
pub use executions::{
    JobExecution, JobExecutionDiagnostics, JobExecutionEvent, JobExecutionIdentity, JobExecutionProjection,
    JobExecutionReference, JobExecutionTime,
};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum JobEntryKind {
    State,
    RetainedRun,
    RetainedStep,
    AgentContext,
    ContinuousAggregate,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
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
            row: culprit_model::JobEntryRow::from_observation(
                observation.source.as_str(),
                &observation.key,
                job_id,
                entry,
                metrics,
            )?,
        })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct JobsReport {
    pub context: NativeReadContext,
    pub sources: Vec<SourceOutcome>,
    pub read_complete: bool,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub entries_limited: bool,
    pub title: ReportText,
    pub summary: ReportText,
    pub limitations: Vec<ReportText>,
    pub entries: Vec<JobEntry>,
    pub executions: JobExecutionProjection,
}
