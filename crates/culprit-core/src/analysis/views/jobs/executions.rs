//! Attach the scheduler's typed observations to a portable execution population.
use crate::{
    ChangeEvent, JobExecution, JobExecutionIdentity, JobExecutionProjection, JobExecutionReference, JobExecutionTime,
    Observation,
};
use culprit_checks::views::jobs as projection;
use culprit_model::{Result, StateSourceCoverage, reports::jobs::JobAcquisitionReference};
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
        entry: impl Fn(&Observation, &JobAcquisitionReference) -> Result<Option<JobExecution>>,
    ) -> Result<Self> {
        let acquisition = projection::acquisition(context, namespace)?;
        let entries =
            observations.iter().filter_map(|row| entry(row, &acquisition).transpose()).collect::<Result<Vec<_>>>()?;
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
            Self::MssqlAgentActive { observed_from: Some(from), observed_until: Some(until), .. } => {
                Some((from, until))
            }
            _ => None,
        }
    }
}

pub(crate) fn reference(
    row: &crate::Observation,
    acquisition: &JobAcquisitionReference,
    native: JobExecutionIdentity,
) -> JobExecutionReference {
    JobExecutionReference {
        acquisition: acquisition.clone(),
        source: row.source.to_string(),
        observation_key: row.key.clone(),
        native,
    }
}
