//! SQL Agent retains separate history rows for a job outcome and each executed step.
use super::{AgentObservation, AgentRowRef, JOBS, MssqlAgentHistory, MssqlAgentJobsMetadata};
use crate::facts::{
    MssqlFact,
    snapshot::{FactIn, OwnSource},
};
use chrono::{NaiveDateTime, TimeDelta};
use culprit_model::{JobExecutionStatus, MeasurementScope, ObservationBounds, SharedResourceKind};
use culprit_protocol::{CollectionTarget, SourcePartition, scheduler::SchedulerOriginal};
use std::collections::BTreeMap;

pub fn measurement(target: &CollectionTarget, partition: &SourcePartition, source: &str) -> Option<MeasurementScope> {
    if source != super::JOBS || !matches!(target, CollectionTarget::Shared(owner) if owner.engine == crate::ID) {
        return None;
    }
    partition.diagnostic_member(target, |kind| kind == SharedResourceKind::Instance).ok()?;
    Some(MeasurementScope::Server)
}

pub struct FailedAgentRun<'a> {
    pub job: &'a str,
    pub run: &'a str,
    /// On the Agent's clock, which has no offset.
    pub started: Option<String>,
}

pub struct AgentOriginal<'a> {
    pub(crate) metadata: &'a MssqlAgentJobsMetadata,
    bounds: ObservationBounds,
}

impl MssqlAgentJobsMetadata {
    pub fn original(&self, source: SchedulerOriginal<'_>) -> Option<AgentOriginal<'_>> {
        if source.source != JOBS
            || !self.matches_sources(source.records, source.coverage)
            || !self.matches_partition(source.target, source.partition)
        {
            return None;
        }
        let bounds = ObservationBounds::new(source.observed_from, source.observed_until)?;
        Some(AgentOriginal { metadata: self, bounds })
    }
}

impl AgentOriginal<'_> {
    pub(crate) fn history<'row>(&self, row: &'row impl AgentObservation) -> Option<&'row MssqlAgentHistory> {
        let sample = row.agent_sample()?;
        let AgentRowRef::History(point) = sample.row else { return None };
        (sample.row.fits(self.metadata, sample.source, &self.bounds) && point.key().is_ok_and(|key| key == sample.key))
            .then_some(point)
    }

    /// The failed job-summary record establishes the outcome. A failed
    /// individual step may add context but cannot establish a failed run.
    pub fn failed_run<'row>(&self, row: &'row impl AgentObservation) -> Option<FailedAgentRun<'row>> {
        let run = self.history(row)?;
        (run.step_id == "0" && run.run_status == 0).then(|| FailedAgentRun {
            job: &run.job_id,
            run: &run.instance_id,
            started: run.local_start(),
        })
    }
}

pub struct FailedAgentStep<'a> {
    pub position: usize,
    pub history: &'a MssqlAgentHistory,
}

/// Positions refer to the same complete history read. A gap in native row IDs can hide an intervening attempt.
pub fn failed_agent_run_steps<'a>(
    history: impl IntoIterator<Item = (usize, &'a MssqlAgentHistory)>,
) -> BTreeMap<usize, FailedAgentStep<'a>> {
    let mut ordered = BTreeMap::new();
    for (position, row) in history {
        let Some(id) = row.instance_id.parse::<i32>().ok().filter(|_| row.is_valid()) else { return BTreeMap::new() };
        if ordered.insert(id, (position, row)).is_some() {
            return BTreeMap::new();
        }
    }
    let mut previous_id = None;
    let mut last_by_job = BTreeMap::new();
    let mut pairs = BTreeMap::new();
    for (id, (position, row)) in ordered {
        if previous_id != id.checked_sub(1) {
            last_by_job.clear();
        }
        previous_id = Some(id);
        if row.step_id != "0" {
            last_by_job.insert(&row.job_id, (position, row));
        } else if let Some((step_position, last)) = last_by_job.remove(&row.job_id)
            && row.execution_status() == JobExecutionStatus::Failed
            && last.execution_status() == JobExecutionStatus::Failed
            && row.reported_server.as_ref().is_some_and(|server| !server.is_empty())
            && row.reported_server == last.reported_server
            && contains_step(row, last)
        {
            pairs.insert(position, FailedAgentStep { position: step_position, history: last });
        }
    }
    pairs
}

fn contains_step(run: &MssqlAgentHistory, step: &MssqlAgentHistory) -> bool {
    let Some((start, end)) = local_interval(run) else { return false };
    local_interval(step).is_some_and(|(step_start, step_end)| start <= step_start && step_end <= end)
}

fn local_interval(row: &MssqlAgentHistory) -> Option<(NaiveDateTime, NaiveDateTime)> {
    let start = row.local_clock()?;
    let seconds = i64::try_from(row.elapsed_seconds()?).ok()?;
    Some((start, start.checked_add_signed(TimeDelta::try_seconds(seconds)?)?))
}

/// The read of jobs that a capture recorded. `None` for a capture of something else.
pub fn recorded_original<Source: OwnSource>(source: &Source) -> Option<AgentOriginal<'_>> {
    let scope: Option<&FactIn<Source::Row>> = source.lend();
    let Some(MssqlFact::MssqlAgentJobsScope { metadata }) = scope else { return None };
    metadata.original(SchedulerOriginal::of(source, source.operational_header()?)?)
}
