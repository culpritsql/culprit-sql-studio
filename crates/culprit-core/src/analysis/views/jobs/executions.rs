//! Attach the scheduler's typed observations to a portable execution population.
use crate::{
    ChangeEvent, JobExecution, JobExecutionDiagnostics, JobExecutionIdentity, JobExecutionProjection,
    JobExecutionReference, JobExecutionTime, Observation,
};
use culprit_checks::views::jobs as projection;
use culprit_model::{
    Result, StateSourceCoverage,
    reports::jobs::{JobAcquisitionReference, NativeExecution},
};
use culprit_protocol::NativeReadContext;

pub(crate) struct RecordedExecutions<'a> {
    acquisition: JobAcquisitionReference,
    entries: Vec<JobExecution>,
    sources: &'a [StateSourceCoverage],
    observations: &'a [Observation],
    read_complete: bool,
}

impl<'a> RecordedExecutions<'a> {
    pub fn bind(
        context: &NativeReadContext,
        sources: &'a [StateSourceCoverage],
        observations: &'a [Observation],
        read_complete: bool,
        namespace: &[u8],
        entry: impl Fn(ExecutionBinding<'_>) -> Result<Option<JobExecution>>,
    ) -> Result<Self> {
        let acquisition = projection::acquisition(context, namespace)?;
        let entries = observations
            .iter()
            .filter_map(|row| entry(ExecutionBinding { row, acquisition: &acquisition }).transpose())
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { acquisition, entries, sources, observations, read_complete })
    }

    pub fn project(self, maximum: usize) -> Result<JobExecutionProjection> {
        projection::project(
            self.entries,
            self.sources,
            self.observations.iter().map(|row| row.source.as_str()),
            self.read_complete,
            maximum,
        )
    }

    pub fn matches_events(self, events: &[&ChangeEvent]) -> Result<bool> {
        projection::matches_events(&self.acquisition, self.entries, events)
    }
}

impl projection::ExecutionTime for JobExecutionTime {
    fn utc_window(&self) -> Option<(&str, Option<&str>)> {
        match self {
            Self::Utc { started_at, reported_until } => Some((started_at, reported_until.as_deref())),
            _ => None,
        }
    }

    fn active_window_bounds(&self) -> Option<(&str, &str)> {
        match self {
            Self::MssqlAgentActive(active) => active.observed_from.as_deref().zip(active.observed_until.as_deref()),
            _ => None,
        }
    }
}

pub(crate) struct ExecutionBinding<'a> {
    pub row: &'a Observation,
    acquisition: &'a JobAcquisitionReference,
}
impl ExecutionBinding<'_> {
    pub fn attach<I, T, D>(
        self,
        record: NativeExecution<I, T, D>,
        identity: fn(I) -> JobExecutionIdentity,
        time: fn(T) -> JobExecutionTime,
        diagnostics: fn(D) -> JobExecutionDiagnostics,
    ) -> JobExecution {
        let reference = JobExecutionReference {
            acquisition: self.acquisition.clone(),
            source: self.row.source.to_string(),
            observation_key: self.row.key.clone(),
            native: identity(record.identity),
        };
        JobExecution {
            reference,
            time: time(record.time),
            diagnostics: diagnostics(record.diagnostics),
            status: record.status,
            label: record.label,
            placement: record.placement,
        }
    }
}
