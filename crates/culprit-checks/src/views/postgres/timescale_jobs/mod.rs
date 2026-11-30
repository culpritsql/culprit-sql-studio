use crate::views::jobs::executions::{reference, timescale_status};
use crate::views::jobs::{entry, outcome, timestamp};
use culprit_core::{
    Error, JobAcquisitionReference, JobEntry, JobEntryKind, JobExecution, JobExecutionDiagnostics,
    JobExecutionIdentity, JobExecutionLabel, JobExecutionLabelOrigin, JobExecutionPlacement, JobExecutionProjection,
    JobExecutionTime, JobsReport, MAX_JOB_EXECUTION_ENTRIES, Metric, Result, format, t, telemetry::*,
};
use std::collections::BTreeMap;

pub(crate) mod continuous_aggregates;
pub(crate) mod executions;
pub(crate) mod points;

pub(crate) fn explain_bounded(
    snapshot: &TimescaleJobsSnapshot,
    read_complete: bool,
    max_entries: usize,
    executions: JobExecutionProjection,
) -> Result<JobsReport> {
    if !snapshot.is_valid_read(read_complete) {
        return Err(Error::invalid(t!("view.jobs.invalid")));
    }
    let mut state_ids = BTreeMap::<&str, usize>::new();
    let mut counts = BTreeMap::<&str, usize>::new();
    let mut selected = snapshot
        .observations
        .iter()
        .map(|row| {
            *counts.entry(&row.source).or_default() += 1;
            if let OperationalFact::Postgres(PostgresOperationalFact::TimescaleJobState(point)) = &row.fact {
                *state_ids.entry(&point.job_id).or_default() += 1;
            }
            (points::priority(&row.fact), &row.source, &row.key, row)
        })
        .collect::<Vec<_>>();
    selected.sort_by(|left, right| (left.0, left.1, left.2).cmp(&(right.0, right.1, right.2)));
    let max_entries = max_entries.min(MAX_JOB_EXECUTION_ENTRIES);
    let entries_limited = selected.len() > max_entries;
    let entries = selected
        .into_iter()
        .take(max_entries)
        .map(|(_, _, _, row)| match &row.fact {
            OperationalFact::Postgres(PostgresOperationalFact::TimescaleJobState(point)) => {
                Ok(points::state(row, point, state_ids.get(point.job_id.as_str()).copied().unwrap_or(0) > 1))
            }
            OperationalFact::Postgres(PostgresOperationalFact::TimescaleJobRun(point)) => Ok(points::run(row, point)),
            OperationalFact::Postgres(PostgresOperationalFact::TimescaleContinuousAggregate(point)) => {
                Ok(continuous_aggregates::entry(row, point))
            }
            _ => Err(Error::invalid(t!("view.jobs.invalid"))),
        })
        .collect::<Result<Vec<_>>>()?;
    let sources = snapshot
        .sources
        .iter()
        .map(|source| outcome(source, counts.get(source.source.as_str()).copied().unwrap_or(0), read_complete))
        .collect();
    let mut limitations = vec![
        t!("view.jobs.limit.point"),
        t!("view.jobs.limit.history"),
        t!("view.jobs.limit.worker"),
        t!("view.jobs.limit.labels"),
        t!("view.jobs.limit.schedule"),
    ];
    if snapshot.metadata.run_visibility != TimescaleJobRunVisibility::DatabaseOwner {
        limitations.push(t!("view.jobs.limit.visibility"));
    }
    if snapshot.metadata.successful_runs_logged != Some(true) {
        limitations.push(t!("view.jobs.limit.logging"));
    }
    if snapshot.metadata.available(TimescaleJobViewKind::ContinuousAggregates) {
        limitations.push(t!("view.jobs.continuous_aggregates.limit"));
    }
    if !snapshot.metadata.available(TimescaleJobViewKind::Statistics) {
        limitations.push(t!("view.jobs.limit.statistics"));
    }
    if !read_complete {
        limitations.push(t!("view.jobs.limit.read"));
    }
    if entries_limited {
        limitations.push(t!("view.jobs.limit.presentation"));
    }
    if state_ids.values().any(|count| *count > 1) {
        limitations.push(t!("view.jobs.limit.duplicates"));
    }
    let has_aggregate_configuration = counts.contains_key(TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE);
    Ok(JobsReport {
        context: snapshot.context.clone(),
        sources,
        read_complete,
        native_rows: snapshot.sources.iter().map(|source| source.records).sum(),
        observed_rows: snapshot.observations.len() as u32,
        entries_limited,
        title: if has_aggregate_configuration {
            t!("view.jobs.continuous_aggregates.report_title")
        } else {
            t!("view.jobs.title")
        },
        summary: if snapshot.metadata.extension.is_none() {
            t!("view.jobs.summary.not_installed")
        } else if snapshot.observations.is_empty() {
            t!("view.jobs.summary.empty")
        } else if has_aggregate_configuration {
            t!("view.jobs.continuous_aggregates.summary")
        } else {
            t!(
                "view.jobs.summary.rows",
                n = snapshot.observations.len(),
                count = format::digits(snapshot.observations.len().to_string())
            )
        },
        limitations,
        entries,
        executions,
    })
}
