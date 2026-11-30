//! Native scheduler points and retained run outcomes share one explanation, without historical ownership joins.
use culprit_core::{
    Error, JobEntry, JobEntryKind, JobExecutionProjection, JobsReport, MAX_JOB_EXECUTION_ENTRIES, Metric, Result,
    SourceOutcome, SourceState, t, telemetry::*,
};
use std::collections::BTreeMap;
pub(crate) mod executions;

pub(crate) fn invalid() -> Error {
    Error::invalid(t!("view.jobs.invalid"))
}

/// Ordinary scans may display independent native positives under unknown identity only with an explicit limit.
/// A known namespace conflict cannot borrow the scan's database; archive explanation remains source-owned.
pub fn explain_snapshot(snapshot: &culprit_core::Snapshot) -> Result<Option<JobsReport>> {
    let Some(read) = snapshot.jobs() else {
        return Ok(None);
    };
    match read.context().target.snapshot_namespace_comparison(snapshot) {
        culprit_core::Comparison::Compatible => explain(read).map(Some),
        culprit_core::Comparison::Incompatible(culprit_core::ComparisonReason::UnknownIdentity) => {
            explain(read).map(|mut report| {
                report.limitations.push(t!("view.observations.limit.namespace"));
                Some(report)
            })
        }
        _ => Err(Error::invalid(t!("view.jobs.invalid"))),
    }
}

pub fn explain(snapshot: &JobsSnapshot) -> Result<JobsReport> {
    explain_bounded(snapshot, MAX_JOB_EXECUTION_ENTRIES)
}
pub fn explain_bounded(snapshot: &JobsSnapshot, max_entries: usize) -> Result<JobsReport> {
    if !snapshot.is_valid() {
        return Err(Error::invalid(t!("view.jobs.invalid")));
    }
    let executions = executions::project(snapshot, max_entries)?;
    let mut report = match snapshot {
        JobsSnapshot::MysqlEvents { snapshot, read_complete } => {
            crate::views::mysql::event_jobs::mysql_events::explain(snapshot, *read_complete, max_entries, executions)
        }
        JobsSnapshot::Timescale { snapshot, read_complete } => {
            crate::views::postgres::timescale_jobs::explain_bounded(snapshot, *read_complete, max_entries, executions)
        }
        JobsSnapshot::MssqlAgent { snapshot, read_complete } => {
            crate::views::mssql::agent_jobs::agent::explain(snapshot, *read_complete, max_entries, executions)
        }
    }?;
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
pub fn execution_projection(read: &JobsSnapshot) -> Result<JobExecutionProjection> {
    if !read.is_valid() {
        return Err(Error::invalid(t!("view.jobs.invalid")));
    }
    executions::project(read, MAX_JOB_EXECUTION_ENTRIES)
}
/// Timeline attachment requires actual original database-namespace agreement; unidentified positives remain in JobsReport.
pub fn execution_events_snapshot(snapshot: &culprit_core::Snapshot) -> Result<Vec<culprit_core::ChangeEvent>> {
    let Some(read) = snapshot.jobs() else {
        return Ok(vec![]);
    };
    if !matches!(read.context().target.snapshot_namespace_comparison(snapshot), culprit_core::Comparison::Compatible) {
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
    row: &OperationalObservation,
    job_id: &str,
    kind: JobEntryKind,
    title: String,
    explanation: String,
    metrics: Vec<Metric>,
) -> JobEntry {
    JobEntry {
        source: row.source.clone(),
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
pub(crate) fn timestamp(point: &TimescaleJobTimestamp) -> String {
    match point {
        TimescaleJobTimestamp::Finite { at } => at.clone(),
        TimescaleJobTimestamp::NegativeInfinity => "-infinity".into(),
        TimescaleJobTimestamp::PositiveInfinity => "infinity".into(),
    }
}
#[cfg(test)]
mod tests;
