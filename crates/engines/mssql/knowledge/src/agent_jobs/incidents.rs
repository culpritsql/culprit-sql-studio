//! SQL Agent retains separate history rows for a job outcome and each executed step.
use super::MssqlAgentHistory;
use chrono::{NaiveDate, NaiveDateTime, TimeDelta};
use culprit_model::{JobExecutionStatus, MeasurementScope, SharedResourceKind};
use culprit_protocol::{CollectionTarget, SourcePartition};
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
}

/// A checked row must be the failed job-summary record itself. Failed steps do not establish failed runs.
pub fn failed_summary<'a>(
    key: &str,
    job: &'a str,
    instance: &'a str,
    step: &str,
    status: i32,
) -> Option<FailedAgentRun<'a>> {
    (step == "0"
        && status == 0
        && MssqlAgentHistory::valid_run(job, instance)
        && key == MssqlAgentHistory::instance_key(instance))
    .then_some(FailedAgentRun { job, run: instance })
}

/// Positions refer to the same complete history read. A gap in native row IDs can hide an intervening attempt.
pub fn failed_agent_run_steps<'a>(
    history: impl IntoIterator<Item = (usize, &'a MssqlAgentHistory)>,
) -> Vec<(usize, usize)> {
    let mut ordered = BTreeMap::new();
    for (position, row) in history {
        let Some(id) = row.instance_id.parse::<i32>().ok().filter(|_| row.is_valid()) else { return vec![] };
        if ordered.insert(id, (position, row)).is_some() {
            return vec![];
        }
    }
    let mut previous_id = None;
    let mut last_by_job = BTreeMap::new();
    let mut pairs = Vec::new();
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
            pairs.push((position, step_position));
        }
    }
    pairs
}

fn contains_step(run: &MssqlAgentHistory, step: &MssqlAgentHistory) -> bool {
    let Some((start, end)) = local_interval(run) else { return false };
    local_interval(step).is_some_and(|(step_start, step_end)| start <= step_start && step_end <= end)
}

fn local_interval(row: &MssqlAgentHistory) -> Option<(NaiveDateTime, NaiveDateTime)> {
    // Both rows use the Agent's server-local clock with whole-second precision.
    let date = NaiveDate::parse_from_str(&row.run_date, "%Y%m%d").ok()?;
    let clock = row.run_time.parse::<u32>().ok()?;
    let start = date.and_hms_opt(clock / 10000, clock / 100 % 100, clock % 100)?;
    let seconds = i64::try_from(row.elapsed_seconds()?).ok()?;
    Some((start, start.checked_add_signed(TimeDelta::try_seconds(seconds)?)?))
}
