//! SQL Agent retains separate history rows for a job outcome and each executed step.
use super::{AgentObservation, AgentRowRef, AgentSampleRef, JOBS, MssqlAgentHistory, MssqlAgentJobsMetadata};
use crate::diagnostic_incident::{MssqlDiagnosticIncident, MssqlIncidentFamily};
use chrono::{NaiveDateTime, TimeDelta};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, HappenedAt, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
};
use culprit_model::{
    JobExecutionStatus, MeasurementScope, ObservationBounds, SharedResourceKind, i18n::MessageValue, message,
};
use culprit_protocol::{
    CollectionTarget, NativeRecordIdentity, SourcePartition,
    diagnostic_revision::{GoodRun, IncidentRecovery, Moment, WorkRow},
    recipes::Asks,
    scheduler::SchedulerOriginal,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use ts_rs::TS;

pub fn measurement(target: &CollectionTarget, partition: &SourcePartition, source: &str) -> Option<MeasurementScope> {
    if source != super::JOBS || !matches!(target, CollectionTarget::Shared(owner) if owner.engine == crate::ID) {
        return None;
    }
    partition.diagnostic_member(target, |kind| kind == SharedResourceKind::Instance).ok()?;
    Some(MeasurementScope::Server)
}

/// A run of a job that the Agent recorded as failed.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct FailedRun {
    pub job: String,
    pub run: String,
}

impl DeclaredCase for FailedRun {
    const KINDS: &'static [CaseKind<Self>] = &[CaseKind {
        asks: Asks::OwnReport,
        limit: IncidentLimit::Once("the job's own retries are over"),
        responsible: crate::who::AGENT_JOB,
        over: IncidentRecovery::FailedRun { listed_in: JOBS, ended: HappenedAt::OnItsRow(MssqlAgentHistory::moment) },
        shown_by: |case| MssqlAgentHistory::valid_run(&case.job, &case.run).then(Extent::default),
        words: CaseWords {
            title: |case| {
                message!("incident.native.agent.failure", job = &case.job, run = MessageValue::name(&case.run))
            },
            next_step: |_| message!("incident.native.agent.next"),
            verify: |_| message!("incident.native.job.verify"),
        },
    }];
}

impl IncidentCase for FailedRun {
    type Incident = MssqlDiagnosticIncident;

    fn family(&self) -> MssqlIncidentFamily {
        MssqlIncidentFamily::AgentJobs
    }

    /// The next failed run of the job belongs to the same incident.
    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        MssqlAgentHistory::is_a_record(identity)
    }

    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        MssqlAgentHistory::is_the_record_of(&self.run, identity)
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(vec![&self.job])
    }
}

impl From<&MssqlAgentHistory> for FailedRun {
    fn from(run: &MssqlAgentHistory) -> Self {
        Self { job: run.job_id.clone(), run: run.instance_id.clone() }
    }
}

impl MssqlAgentHistory {
    /// The Agent's clock is the server's own and has no offset. Its number counts on with every record.
    fn moment(&self) -> Option<Moment> {
        Some(Moment::numbered(self.instance_id.parse().ok()?, self.local_start()))
    }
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
        let sample = self.accepted(row)?;
        let AgentRowRef::History(point) = sample.row else { return None };
        point.key().is_ok_and(|key| key == sample.key).then_some(point)
    }

    /// What this row was read as, if the read could show such a row.
    fn accepted<'row>(&self, row: &'row impl AgentObservation) -> Option<AgentSampleRef<'row>> {
        row.agent_sample().filter(|sample| sample.row.fits(self.metadata, sample.source, &self.bounds))
    }

    /// The failed job-summary record establishes the outcome. A failed
    /// individual step may add context but cannot establish a failed run.
    pub fn failed_run<'row>(&self, row: &'row impl AgentObservation) -> Option<&'row MssqlAgentHistory> {
        self.run_that_ended(row, JobExecutionStatus::Failed)
    }

    /// The list of the jobs has each of them, and the history has every run with its outcome. A step that went well says
    /// nothing about the job either.
    pub fn work<'row>(&self, row: &'row impl AgentObservation) -> Option<(&'row str, WorkRow)> {
        let sample = self.accepted(row)?;
        if let AgentRowRef::Job(job) = sample.row {
            let is_its_row = job.key().is_ok_and(|key| key == sample.key);
            return is_its_row.then_some((&job.job_id, WorkRow { is_listed: true, went_well: None }));
        }
        let run = self.run_that_ended(row, JobExecutionStatus::Succeeded)?;
        Some((&run.job_id, WorkRow { is_listed: false, went_well: Some(GoodRun::Listed(run.moment()?)) }))
    }

    fn run_that_ended<'row>(
        &self,
        row: &'row impl AgentObservation,
        status: JobExecutionStatus,
    ) -> Option<&'row MssqlAgentHistory> {
        self.history(row).filter(|run| run.step_id == "0" && run.execution_status() == status)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_jobs::{HISTORY, tests::metadata};
    use culprit_model::UtcInstant;

    const AT: &str = "2026-12-30T08:00:00Z";

    struct Row {
        key: String,
        run: MssqlAgentHistory,
    }

    impl AgentObservation for Row {
        fn agent_sample(&self) -> Option<AgentSampleRef<'_>> {
            Some(AgentSampleRef { source: HISTORY, key: &self.key, row: AgentRowRef::History(&self.run) })
        }
    }

    fn row(step_id: &str, run_status: i32) -> Row {
        let run = MssqlAgentHistory {
            observed_at: UtcInstant::parse(AT).unwrap(),
            job_id: "aa100000-0000-0000-0000-000000000001".into(),
            instance_id: "41".into(),
            step_id: step_id.into(),
            stored_step_name: None,
            run_status,
            run_date: "20261230".into(),
            run_time: "75500".into(),
            run_duration: "10".into(),
            sql_message_id: "0".into(),
            sql_severity: "0".into(),
            retries_attempted: "0".into(),
            reported_server: None,
        };
        Row { key: run.key().unwrap(), run }
    }

    #[test]
    fn only_the_record_of_the_whole_job_says_how_a_run_ended() {
        let metadata = metadata(8);
        let original = AgentOriginal { metadata: &metadata, bounds: ObservationBounds::new(AT, AT).unwrap() };
        let (whole_job, one_step) = ("0", "1");
        let (failed, succeeded) = (0, 1);

        assert!(original.failed_run(&row(whole_job, failed)).is_some());
        assert!(original.failed_run(&row(whole_job, succeeded)).is_none());
        assert!(original.failed_run(&row(one_step, failed)).is_none());

        assert!(original.work(&row(whole_job, succeeded)).is_some_and(|(_, work)| work.went_well.is_some()));
        assert!(original.work(&row(whole_job, failed)).is_none());
        assert!(original.work(&row(one_step, succeeded)).is_none());
    }
}
