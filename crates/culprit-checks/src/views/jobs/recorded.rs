//! What a saved read of a scheduler tells, whichever engine's it is.
use super::{ActiveWindowEvent, ExecutionTime, acquisition, invalid, matches_events, project};
use culprit_check_kit::{
    own_schedule::{OwnSchedule, ReportScope, ScheduleReport},
    sections::job_source_outcome,
};
use culprit_model::{
    Result, SourceOutcome, StateSourceCoverage,
    events::ChangeEvent,
    locate_error,
    reports::jobs::{
        JobAcquisitionReference, JobExecution, JobExecutionProjection, JobExecutionReference, NativeJobIdentity,
    },
};
use culprit_protocol::{NativeReadContext, own_rows::StoredRow};
use std::collections::BTreeMap;

/// The runs that the rows record, each with the read that saw it.
pub struct RecordedRuns<'a, Row, Identity, Time, Diagnostics> {
    acquisition: JobAcquisitionReference,
    entries: Vec<JobExecution<Identity, Time, Diagnostics>>,
    sources: &'a [StateSourceCoverage],
    rows: &'a [Row],
    complete: bool,
    active_window_event: ActiveWindowEvent,
}

impl<'a, Row, Identity, Time, Diagnostics> RecordedRuns<'a, Row, Identity, Time, Diagnostics>
where
    Row: StoredRow + 'static,
    Identity: NativeJobIdentity + Clone + PartialEq,
    Time: ExecutionTime,
{
    pub fn of<Own>(own: &'a Own) -> Result<Self>
    where
        Own: OwnSchedule<Row>,
        Own::Identity: Into<Identity>,
        Own::Time: Into<Time>,
        Option<Own::Diagnostics>: Into<Diagnostics>,
    {
        let read = own.schedule().ok_or_else(|| locate_error!(invalid()))?;
        let snapshot = read.snapshot;
        let acquisition = acquisition(&snapshot.context, &Own::namespace(&snapshot.metadata)?)?;
        let entries = Own::runs(&read)?
            .into_iter()
            .map(|(row, run)| {
                let sample = row.sample();
                JobExecution {
                    reference: JobExecutionReference {
                        acquisition: acquisition.clone(),
                        source: sample.source.as_str().to_owned(),
                        observation_key: sample.key.to_owned(),
                        native: run.identity.into(),
                    },
                    status: run.status,
                    label: run.label,
                    time: run.time.into(),
                    diagnostics: run.diagnostics.into(),
                    placement: run.placement,
                }
            })
            .collect();
        Ok(Self {
            acquisition,
            entries,
            sources: &snapshot.sources,
            rows: &snapshot.observations,
            complete: read.complete,
            active_window_event: Own::active_window_event,
        })
    }

    pub fn project(self, maximum: usize) -> Result<JobExecutionProjection<Identity, Time, Diagnostics>> {
        project(
            self.entries,
            self.sources,
            self.rows.iter().map(|row| row.sample().source.as_str()),
            self.complete,
            maximum,
            self.active_window_event,
        )
    }

    pub fn matches_events(self, events: &[&ChangeEvent<Identity>]) -> Result<bool> {
        matches_events(&self.acquisition, self.entries, events)
    }
}

/// The report without its runs.
pub struct ScheduleView<'a> {
    pub context: &'a NativeReadContext,
    pub read_complete: bool,
    pub sources: Vec<SourceOutcome>,
    /// How many rows the server had, and how many of them are here.
    pub native_rows: u32,
    pub observed_rows: u32,
    pub entries_limited: bool,
    pub told: ScheduleReport,
}

pub fn view<'a, Own, Row>(own: &'a Own, scope: &ReportScope<'_>) -> Result<ScheduleView<'a>>
where
    Own: OwnSchedule<Row>,
    Row: StoredRow + 'static,
{
    let read = own.schedule().ok_or_else(|| locate_error!(invalid()))?;
    let (snapshot, read_complete) = (read.snapshot, read.complete);
    let mut counts = BTreeMap::<&str, usize>::new();
    for row in &snapshot.observations {
        *counts.entry(row.sample().source.as_str()).or_default() += 1;
    }
    let sources = snapshot
        .sources
        .iter()
        .map(|source| {
            let rows = counts.get(source.source.as_str()).copied().unwrap_or_default();
            job_source_outcome(source, rows, read_complete)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(ScheduleView {
        context: &snapshot.context,
        read_complete,
        sources,
        native_rows: snapshot.sources.iter().map(|source| source.records).sum(),
        observed_rows: snapshot.observations.len() as u32,
        entries_limited: snapshot.observations.len() > scope.limit,
        told: Own::report(&read, scope)?,
    })
}

#[cfg(test)]
mod tests;
