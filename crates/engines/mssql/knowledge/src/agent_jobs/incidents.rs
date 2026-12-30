//! SQL Agent retains separate history rows for a job outcome and each executed step.
use super::{
    AgentObservation, AgentRowRef, AgentSampleRef, JOBS, MssqlAgentHistory, MssqlAgentJob, MssqlAgentJobsMetadata,
};
use crate::diagnostic_incident::{MssqlDiagnosticIncident, MssqlIncidentFamily};
use chrono::{NaiveDateTime, TimeDelta};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, HappenedAt, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
    named_parts::Names,
};
use culprit_model::{
    JobExecutionStatus, MeasurementScope, NativeIdentity, ObservationBounds, SharedResourceKind,
    derived_diagnosis::DerivedPartKind, i18n::MessageValue, message,
};
use culprit_protocol::{
    CollectionTarget, NativeRecordIdentity, SourcePartition,
    derived_diagnosis::responsibility::{PartEvidence, PartName},
    diagnostic_revision::{GoodRun, IncidentRecovery, Moment, WorkRow},
    recipes::{Asks, First, Opener},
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
    /// The history names a job only by its number. `None` if the list of the jobs doesn't have it any more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub name: Option<String>,
}

impl DeclaredCase for FailedRun {
    const KIND: CaseKind<Self> = CaseKind {
        opened_by: &[Opener::Read("mssql.agent-jobs", First::Sorted("first_ones.place"))],
        asks: Asks::OwnReport,
        limit: IncidentLimit::Once("the job's own retries are over"),
        responsible: crate::who::AGENT_JOB,
        names: &[Names::Part {
            kind: DerivedPartKind::Job,
            shown_by: PartEvidence::EngineReported,
            name: |case| Some(PartName::new(case.shown_name()).identified(NativeIdentity::new(&case.job))),
        }],
        over: IncidentRecovery::FailedRun { listed_in: JOBS, ended: HappenedAt::OnItsRow(MssqlAgentHistory::moment) },
        shown_by: |case| MssqlAgentHistory::valid_run(&case.job, &case.run).then(Extent::default),
        words: CaseWords {
            title: |case| {
                message!("incident.native.agent.failure", job = case.shown_name(), run = MessageValue::name(&case.run))
            },
            next_step: |_| message!("incident.native.agent.next"),
            verify: |_| message!("incident.native.job.verify"),
        },
    };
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
        Self { job: run.job_id.clone(), run: run.instance_id.clone(), name: None }
    }
}

impl FailedRun {
    fn shown_name(&self) -> &str {
        self.name.as_ref().unwrap_or(&self.job)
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

    /// The runs that these rows show together, each with the place of its row. Only the list of the jobs has their names.
    pub fn failed_runs<'row, Row: AgentObservation + 'row>(
        &self,
        rows: impl Iterator<Item = (usize, &'row Row)> + Clone,
    ) -> Vec<(usize, FailedRun)> {
        let listed = rows.clone().filter_map(|(_, row)| self.listed(row)).map(|job| (&job.job_id, &job.name));
        let names: BTreeMap<_, _> = listed.collect();
        let failed = |(place, row)| {
            let run = FailedRun::from(self.failed_run(row)?);
            let name = names.get(&run.job).map(|name| name.to_string());
            Some((place, FailedRun { name, ..run }))
        };
        rows.filter_map(failed).collect()
    }

    fn listed<'row>(&self, row: &'row impl AgentObservation) -> Option<&'row MssqlAgentJob> {
        let sample = self.accepted(row)?;
        let AgentRowRef::Job(job) = sample.row else { return None };
        job.key().is_ok_and(|key| key == sample.key).then_some(job)
    }

    /// The list of the jobs has each of them, and the history has every run with its outcome. A step that went well says
    /// nothing about the job either.
    pub fn work<'row>(&self, row: &'row impl AgentObservation) -> Option<(&'row str, WorkRow)> {
        if let Some(job) = self.listed(row) {
            return Some((&job.job_id, WorkRow { is_listed: true, went_well: None }));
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

/// The step whose failure ended a run is the record that the Agent wrote for this job before the one of the whole run.
pub fn failed_agent_run_steps<'a>(
    history: impl IntoIterator<Item = (usize, &'a MssqlAgentHistory)>,
) -> BTreeMap<usize, FailedAgentStep<'a>> {
    let mut records = BTreeMap::new();
    for (position, row) in history {
        if !row.is_valid() || records.insert(row.instance_id.as_str(), (position, row)).is_some() {
            return BTreeMap::new();
        }
    }
    let failed = |row: &MssqlAgentHistory| row.execution_status() == JobExecutionStatus::Failed;
    let runs = records.values().filter(|(_, run)| run.step_id == "0" && failed(run));
    runs.filter_map(|&(position, run)| {
        let &(step_position, step) = records.get(run.record_before.as_deref()?)?;
        let belongs = step.step_id != "0"
            && failed(step)
            && step.job_id == run.job_id
            && run.reported_server.as_ref().is_some_and(|server| !server.is_empty())
            && run.reported_server == step.reported_server
            && contains_step(run, step);
        belongs.then_some((position, FailedAgentStep { position: step_position, history: step }))
    })
    .collect()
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

    enum Row {
        Run(MssqlAgentHistory, String),
        Job(MssqlAgentJob, String),
    }

    impl AgentObservation for Row {
        fn agent_sample(&self) -> Option<AgentSampleRef<'_>> {
            Some(match self {
                Self::Run(run, key) => AgentSampleRef { source: HISTORY, key, row: AgentRowRef::History(run) },
                Self::Job(job, key) => AgentSampleRef { source: JOBS, key, row: AgentRowRef::Job(job) },
            })
        }
    }

    const JOB: &str = "aa100000-0000-0000-0000-000000000001";

    fn listed(job_id: &str, name: &str) -> Row {
        let job = MssqlAgentJob {
            observed_at: UtcInstant::parse(AT).unwrap(),
            job_id: job_id.into(),
            name: name.into(),
            enabled: true,
            start_step_id: "1".into(),
            version_number: "1".into(),
            created_without_offset: None,
            modified_without_offset: None,
            activity: None,
        };
        let key = job.key().unwrap();
        Row::Job(job, key)
    }

    fn row(step_id: &str, run_status: i32) -> Row {
        let run = MssqlAgentHistory {
            observed_at: UtcInstant::parse(AT).unwrap(),
            job_id: JOB.into(),
            instance_id: "41".into(),
            record_before: None,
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
        let key = run.key().unwrap();
        Row::Run(run, key)
    }

    #[test]
    fn a_failed_run_has_the_name_that_the_list_of_the_jobs_gives_its_job() {
        let metadata = metadata(8);
        let original = AgentOriginal { metadata: &metadata, bounds: ObservationBounds::new(AT, AT).unwrap() };
        let named = |jobs: &[Row]| {
            let run = row("0", 0);
            let rows = std::iter::once(&run).chain(jobs).enumerate();
            let mut failed = original.failed_runs(rows);
            assert_eq!(failed.len(), 1);
            failed.remove(0).1.name
        };
        let another = "aa100000-0000-0000-0000-000000000002";
        let jobs = [listed(another, "Hourly load"), listed(JOB, "Nightly load")];
        assert_eq!(named(&jobs).as_deref(), Some("Nightly load"));
        assert_eq!(named(&jobs[..1]), None, "somebody deleted the job");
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
