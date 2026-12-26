//! Attach the scheduler's typed observations to a portable execution population.
use crate::{
    ChangeEvent, JobExecution, JobExecutionDiagnostics, JobExecutionIdentity, JobExecutionProjection,
    JobExecutionReference, JobExecutionTime, Observation,
};
use culprit_checks::views::jobs as projection;
use culprit_model::{
    Result, StateSourceCoverage,
    reports::jobs::{JobAcquisitionReference, NativeExecution, OwnRunTime},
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
            Self::Engine(_) => None,
        }
    }

    fn active_window_bounds(&self) -> Option<(&str, &str)> {
        match self {
            Self::Utc { .. } => None,
            Self::Engine(own) => own.active_window(),
        }
    }
}

pub(crate) struct ExecutionBinding<'a> {
    pub row: &'a Observation,
    acquisition: &'a JobAcquisitionReference,
}
impl ExecutionBinding<'_> {
    pub fn attach(
        self,
        record: NativeExecution<
            impl Into<JobExecutionIdentity>,
            impl Into<JobExecutionTime>,
            impl Into<JobExecutionDiagnostics>,
        >,
    ) -> JobExecution {
        let reference = JobExecutionReference {
            acquisition: self.acquisition.clone(),
            source: self.row.source.to_string(),
            observation_key: self.row.key.clone(),
            native: record.identity.into(),
        };
        JobExecution {
            reference,
            time: record.time.into(),
            diagnostics: record.diagnostics.into(),
            status: record.status,
            label: record.label,
            placement: record.placement,
        }
    }
}
