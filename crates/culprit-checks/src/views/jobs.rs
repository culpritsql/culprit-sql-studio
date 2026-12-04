//! Native scheduler points and retained run outcomes share one explanation, without historical ownership joins.
use culprit_core::{
    JobEntry, JobEntryKind, JobExecutionProjection, JobsReport, MAX_JOB_EXECUTION_ENTRIES, SourceOutcome, SourceState,
    facts::EngineFact, telemetry::*,
};
use culprit_model::{Error, Metric, Result, locate_error, t};
use std::collections::BTreeMap;
pub(crate) mod executions;
mod shared;

pub(crate) use shared::section_from_report;
pub use shared::section_snapshot;

pub(crate) fn invalid() -> Error {
    Error::invalid(t!("view.jobs.invalid"))
}

pub(crate) fn primary_source(fact: &EngineFact) -> Option<&'static str> {
    executions::descriptor(fact).map(|desc| desc.primary_source)
}

/// Ordinary scans may display independent native positives under unknown identity only with an explicit limit.
/// A known namespace conflict cannot borrow the scan's database; archive explanation remains source-owned.
pub fn explain_snapshot(
    snapshot: &culprit_core::SnapshotDraft,
    engine: culprit_core::EngineAccess,
) -> Result<Option<JobsReport>> {
    Ok(explained_snapshot(snapshot, engine)?.map(|(report, _)| report))
}

pub(crate) fn explained_snapshot(
    snapshot: &culprit_core::SnapshotDraft,
    engine: culprit_core::EngineAccess,
) -> Result<Option<(JobsReport, bool)>> {
    let Some(read) = snapshot.jobs_fact() else {
        return Ok(None);
    };
    let desc = executions::descriptor(read).ok_or_else(|| locate_error!(invalid()))?;
    let namespace_unknown = match desc.context.target.snapshot_namespace_comparison(snapshot) {
        culprit_core::Comparison::Compatible => false,
        culprit_core::Comparison::Incompatible(culprit_core::ComparisonReason::UnknownIdentity) => true,
        _ => return Err(locate_error!(Error::invalid(t!("view.jobs.invalid")))),
    };
    validate(read)?;
    engine.require_owner(desc.context.target.engine())?;
    let mut report = explain_validated(read, MAX_JOB_EXECUTION_ENTRIES, engine)?;
    if namespace_unknown {
        report.limitations.push(t!("view.observations.limit.namespace"));
    }
    Ok(Some((report, !namespace_unknown)))
}

pub fn explain(fact: &EngineFact, engine: culprit_core::EngineAccess) -> Result<JobsReport> {
    explain_bounded(fact, MAX_JOB_EXECUTION_ENTRIES, engine)
}
pub fn explain_bounded(
    fact: &EngineFact,
    max_entries: usize,
    engine: culprit_core::EngineAccess,
) -> Result<JobsReport> {
    validate(fact)?;
    explain_validated(fact, max_entries, engine)
}

fn validate(fact: &EngineFact) -> Result<()> {
    if !fact.is_valid_jobs_read() {
        return Err(locate_error!(Error::invalid(t!("view.jobs.invalid"))));
    }
    Ok(())
}

fn explain_validated(fact: &EngineFact, max_entries: usize, engine: culprit_core::EngineAccess) -> Result<JobsReport> {
    let executions = executions::project(fact, max_entries)?;
    let mut report = crate::views::mysql::event_jobs::try_explain(fact, max_entries, &executions, engine)
        .or_else(|| crate::views::postgres::timescale_jobs::try_explain(fact, max_entries, &executions, engine))
        .or_else(|| crate::views::mssql::agent_jobs::try_explain(fact, max_entries, &executions))
        .ok_or_else(|| locate_error!(invalid()))??;
    report.limitations.push(t!("view.jobs.execution.limit.records"));
    report.limitations.push(t!("view.jobs.execution.limit.cause"));
    report.limitations.push(t!(
        "view.jobs.execution.limit.placement",
        placed = report.executions.assessment.utc_placed_records,
        unplaced = report.executions.assessment.unplaced_records
    ));
    Ok(report)
}
/// Native records only. Read completion and native source coverage remain independent.
pub fn execution_projection(read: &EngineFact) -> Result<JobExecutionProjection> {
    if !read.is_valid_jobs_read() {
        return Err(locate_error!(Error::invalid(t!("view.jobs.invalid"))));
    }
    executions::project(read, MAX_JOB_EXECUTION_ENTRIES)
}
/// Verify a retained execution receipt against the original native read without projecting timeline text.
pub fn recorded_executions_match(
    snapshot: &culprit_core::SnapshotDraft,
    events: &[&culprit_core::ChangeEvent],
) -> Result<bool> {
    if events.is_empty() {
        return Ok(true);
    }
    let Some(read) = snapshot.jobs_fact() else { return Ok(false) };
    let Some(context) = read.jobs_context() else { return Ok(false) };
    if events.iter().any(|event| !event.job_execution.as_ref().is_some_and(|job| job.reference.is_valid()))
        || !read.is_valid_jobs_read()
        || !context.target.snapshot_namespace_comparison(snapshot).allows_comparison()
    {
        return Ok(false);
    }
    executions::matches_events(read, events)
}

/// Timeline attachment requires actual original database-namespace agreement; unidentified positives remain in JobsReport.
pub fn execution_events_snapshot(snapshot: &culprit_core::SnapshotDraft) -> Result<Vec<culprit_core::ChangeEvent>> {
    let Some(read) = snapshot.jobs_fact() else {
        return Ok(vec![]);
    };
    let Some(desc) = executions::descriptor(read) else {
        return Ok(vec![]);
    };
    if !matches!(desc.context.target.snapshot_namespace_comparison(snapshot), culprit_core::Comparison::Compatible) {
        return Ok(vec![]);
    }
    execution_projection(read).map(|projection| projection.events)
}

pub(crate) fn outcome(source: &StateSourceCoverage, rows: usize, read_complete: bool) -> SourceOutcome {
    let readable = matches!(source.state, SourceState::Collected | SourceState::Empty | SourceState::Partial);
    let missing = readable && (!read_complete || rows != source.records as usize);
    let reason = if missing {
        Some(t!("view.jobs.limit.read"))
    } else if let Some(stop) = source.stopped {
        Some(stop.error().message)
    } else if source.error_code.is_some() {
        Some(t!("view.jobs.source.unavailable"))
    } else if source.state == SourceState::Partial {
        Some(t!("view.jobs.source.partial"))
    } else {
        None
    };
    SourceOutcome {
        source: source.source.clone(),
        state: if missing { SourceState::Partial } else { source.state },
        reason: (reason).map(culprit_core::LocalizedText::raw),
    }
}
pub(crate) fn entry(
    row: &culprit_core::Observation,
    job_id: &str,
    kind: JobEntryKind,
    title: String,
    explanation: String,
    metrics: Vec<Metric>,
) -> JobEntry {
    JobEntry {
        source: row.source.to_string(),
        observation_key: row.key.clone(),
        job_id: Some(job_id.into()),
        kind,
        title,
        explanation,
        metrics,
        investigation: t!("view.jobs.investigate"),
        verify: t!("view.jobs.verify"),
    }
}

#[cfg(test)]
mod tests;
