use crate::views::jobs::executions::{JobsReadDescriptor, reference};
use crate::views::jobs::{entry, invalid, outcome};
use culprit_core::{
    JobAcquisitionReference, JobEntry, JobEntryKind, JobExecution, JobExecutionDiagnostics, JobExecutionIdentity,
    JobExecutionLabel, JobExecutionLabelOrigin, JobExecutionPlacement, JobExecutionProjection, JobExecutionStatus,
    JobExecutionTime, JobsReport, MAX_JOB_EXECUTION_ENTRIES,
    facts::{EngineFact, PostgresFact},
    telemetry::*,
};
use culprit_model::{Error, Metric, Result, format, locate_error, t};
use std::collections::BTreeMap;

pub(crate) mod continuous_aggregates;
pub(crate) mod executions;
pub(crate) mod points;

pub(crate) fn timestamp(point: &TimescaleJobTimestamp) -> String {
    match point {
        TimescaleJobTimestamp::Finite { at } => at.clone(),
        TimescaleJobTimestamp::NegativeInfinity => "-infinity".into(),
        TimescaleJobTimestamp::PositiveInfinity => "infinity".into(),
    }
}

pub(crate) fn timescale_status(point: &TimescaleJobRun) -> JobExecutionStatus {
    match (point.succeeded, point.finished_at.as_ref()) {
        (Some(false), Some(_)) => JobExecutionStatus::Failed,
        (Some(true), Some(_)) => JobExecutionStatus::Succeeded,
        _ => JobExecutionStatus::Unknown,
    }
}

pub(crate) fn descriptor(fact: &EngineFact) -> Option<JobsReadDescriptor<'_>> {
    let EngineFact::Postgres(PostgresFact::TimescaleJobs { snapshot, read_complete }) = fact else {
        return None;
    };
    let namespace_bytes = serde_json::to_vec(&(
        TIMESCALE_JOBS_SOURCE,
        &snapshot.metadata.extension,
        snapshot.metadata.run_view,
        snapshot.metadata.run_view.and_then(|view| snapshot.metadata.view(view)),
    ))
    .map_err(|_| locate_error!(invalid()));
    Some(JobsReadDescriptor {
        primary_source: TIMESCALE_JOBS_SOURCE,
        context: &snapshot.context,
        sources: &snapshot.sources,
        observations: &snapshot.observations,
        read_complete: *read_complete,
        namespace_bytes,
        collect_entries: Box::new(move |acquisition| {
            let mut out = Vec::new();
            for row in &snapshot.observations {
                if let Some(entry) = executions::entry(row, acquisition)? {
                    out.push(entry);
                }
            }
            Ok(out)
        }),
    })
}

pub(crate) fn try_explain(
    fact: &EngineFact,
    max_entries: usize,
    executions: &JobExecutionProjection,
    engine: culprit_core::EngineAccess,
) -> Option<Result<JobsReport>> {
    let EngineFact::Postgres(PostgresFact::TimescaleJobs { snapshot, read_complete }) = fact else {
        return None;
    };
    Some(explain_bounded(snapshot, *read_complete, max_entries, executions.clone(), engine))
}

pub(crate) fn explain_bounded(
    snapshot: &TimescaleJobsSnapshot,
    read_complete: bool,
    max_entries: usize,
    executions: JobExecutionProjection,
    engine: culprit_core::EngineAccess,
) -> Result<JobsReport> {
    engine.require_owner(snapshot.context.target.engine())?;
    if !snapshot.is_valid_read(read_complete) {
        return Err(locate_error!(Error::invalid(t!("view.jobs.invalid"))));
    }
    let mut state_ids = BTreeMap::<&str, usize>::new();
    let mut counts = BTreeMap::<&str, usize>::new();
    let mut selected = snapshot
        .observations
        .iter()
        .map(|row| {
            *counts.entry(&row.source).or_default() += 1;
            if let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                culprit_core::facts::PostgresFact::TimescaleJobState(point),
            )) = &row.body
            {
                *state_ids.entry(&point.job_id).or_default() += 1;
            }
            (points::priority(&row.body), &row.source, &row.key, row)
        })
        .collect::<Vec<_>>();
    selected.sort_by(|left, right| (left.0, left.1, left.2).cmp(&(right.0, right.1, right.2)));
    let max_entries = max_entries.min(MAX_JOB_EXECUTION_ENTRIES);
    let entries_limited = selected.len() > max_entries;
    let entries = selected
        .into_iter()
        .take(max_entries)
        .map(|(_, _, _, row)| match &row.body {
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                culprit_core::facts::PostgresFact::TimescaleJobState(point),
            )) => Ok(points::state(row, point, state_ids.get(point.job_id.as_str()).copied().unwrap_or(0) > 1)),
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                culprit_core::facts::PostgresFact::TimescaleJobRun(point),
            )) => Ok(points::run(row, point)),
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                culprit_core::facts::PostgresFact::TimescaleContinuousAggregate(point),
            )) => Ok(continuous_aggregates::entry(row, point, engine.profile().dialect())),
            _ => Err(locate_error!(Error::invalid(t!("view.jobs.invalid")))),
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
