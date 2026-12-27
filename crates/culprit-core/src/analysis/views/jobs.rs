//! Native scheduler points and retained run outcomes share one explanation, without historical ownership joins.
use crate::{
    JobExecutionDiagnostics, JobExecutionIdentity, JobExecutionProjection, JobExecutionTime, JobsReport, Observation,
    facts::EngineFact,
};
use culprit_check_kit::own_schedule::{ReportScope, ScheduleReport};
use culprit_checks::views::jobs::{ExecutionTime, RecordedRuns, place_executions};
use culprit_model::reports::jobs::{MAX_JOB_EXECUTION_ENTRIES, OwnRunTime as _};
use culprit_model::{Error, Result, SourceState, coverage::source_outcome, locate_error, message, t};
mod shared;

pub(crate) use shared::{bind_contribution, project_snapshot};
pub use shared::{published_section, retained_section};

/// The runs in a saved read of any engine's scheduler.
pub(crate) type JobRuns<'a> =
    RecordedRuns<'a, Observation, JobExecutionIdentity, JobExecutionTime, JobExecutionDiagnostics>;

impl ExecutionTime for JobExecutionTime {
    fn utc_window(&self) -> Option<(&str, Option<&str>)> {
        match self {
            Self::Utc { started_at, reported_until } => Some((started_at, reported_until.as_deref())),
            Self::Engine(_) => None,
        }
    }

    fn active_window_bounds(&self) -> Option<(&str, &str)> {
        match self {
            Self::Utc { .. } => None,
            Self::Engine(own) => own.active_window(),
        }
    }
}

pub(crate) fn invalid() -> Error {
    Error::invalid(t!("view.jobs.invalid"))
}

pub(crate) struct SnapshotJobsRead<'a> {
    pub(crate) source: &'a str,
    read: &'a EngineFact,
    namespace: culprit_model::time::Comparison,
    engine: culprit_model::engine_access::EngineAccess,
    roster: &'a culprit_model::Roster,
}

/// Classify coverage only after checking the original's shape, declaration and owner.
pub(crate) fn snapshot_read<'a>(
    snapshot: &'a crate::SnapshotDraft,
    engine: culprit_model::engine_access::EngineAccess,
    roster: &'a culprit_model::Roster,
) -> Result<Option<SnapshotJobsRead<'a>>> {
    engine.require_owner(&snapshot.server.engine)?;
    let Some(read) = snapshot.jobs_fact()? else {
        return Ok(None);
    };
    engine.require_owner(read.engine())?;
    let (source, _) = read.singleton_envelope().ok_or_else(|| locate_error!(invalid()))?;
    let context = read.jobs_context().ok_or_else(|| locate_error!(invalid()))?;
    let declaration =
        crate::own_policies(&engine.resolved().id()).jobs.ok_or(culprit_model::EngineRefusal::InvalidSource)?;
    if !declaration.owns(&engine.id(), source) {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    validate(read)?;
    engine.require_owner(context.target.engine())?;
    admit_read(read, engine, roster)?;
    if source_outcome(&snapshot.sources, source).is_some_and(|outcome| outcome.state == SourceState::Unavailable) {
        return Ok(None);
    }
    let namespace = snapshot.compare_target_namespace(&context.target);
    Ok(Some(SnapshotJobsRead { source, read, namespace, engine, roster }))
}

impl SnapshotJobsRead<'_> {
    pub(crate) fn explain(self) -> Result<JobsReport> {
        let namespace_unknown = self.namespace.unknown_unless_refused().ok_or_else(|| locate_error!(invalid()))?;
        let mut report = explain_admitted(self.read, MAX_JOB_EXECUTION_ENTRIES, self.engine, self.roster)?;
        if namespace_unknown {
            for entry in &mut report.entries {
                entry.row.occurred_at = None;
            }
            report.limitations.push(message!("view.observations.limit.namespace").into());
        }
        Ok(report)
    }
}

/// Ordinary scans may display independent native positives under unknown identity only with an explicit limit.
/// A known namespace conflict cannot borrow the scan's database; archive explanation remains source-owned.
pub fn explain_snapshot(
    snapshot: &crate::SnapshotDraft,
    engine: culprit_model::engine_access::EngineAccess,
    roster: &culprit_model::Roster,
) -> Result<Option<JobsReport>> {
    snapshot_read(snapshot, engine, roster)?.map(SnapshotJobsRead::explain).transpose()
}

pub fn explain(
    fact: &EngineFact,
    engine: culprit_model::engine_access::EngineAccess,
    roster: &culprit_model::Roster,
) -> Result<JobsReport> {
    explain_bounded(fact, MAX_JOB_EXECUTION_ENTRIES, engine, roster)
}
pub fn explain_bounded(
    fact: &EngineFact,
    max_entries: usize,
    engine: culprit_model::engine_access::EngineAccess,
    roster: &culprit_model::Roster,
) -> Result<JobsReport> {
    validate(fact)?;
    engine.require_owner(fact.engine())?;
    admit_read(fact, engine, roster)?;
    explain_admitted(fact, max_entries, engine, roster)
}

fn validate(fact: &EngineFact) -> Result<()> {
    if !fact.is_valid_jobs_read() {
        return Err(locate_error!(Error::invalid(t!("view.jobs.invalid"))));
    }
    Ok(())
}

fn admit_read(
    fact: &EngineFact,
    engine: culprit_model::engine_access::EngineAccess,
    roster: &culprit_model::Roster,
) -> Result<()> {
    let admitted = roster.require(&engine.id())?;
    if !std::ptr::eq(admitted.spec(), engine.profile()) {
        return Err(locate_error!(invalid()));
    }
    roster.admit_value(fact)?;
    Ok(())
}

fn explain_admitted(
    fact: &EngineFact,
    max_entries: usize,
    engine: culprit_model::engine_access::EngineAccess,
    roster: &culprit_model::Roster,
) -> Result<JobsReport> {
    let executions = fact.recorded_runs()?.project(max_entries)?;
    let view = fact.schedule_view(&ReportScope {
        limit: max_entries.min(MAX_JOB_EXECUTION_ENTRIES),
        roster,
        dialect: engine.profile().dialect(),
    })?;
    engine.require_owner(view.context.target.engine())?;
    let ScheduleReport { title, summary, mut limitations, mut entries } = view.told;
    place_executions(entries.iter_mut().map(|entry| &mut entry.row), &executions.entries)?;
    limitations.push(message!("view.jobs.execution.limit.records").into());
    limitations.push(message!("view.jobs.execution.limit.cause").into());
    limitations.push(
        message!(
            "view.jobs.execution.limit.placement",
            placed = executions.assessment.utc_placed_records,
            unplaced = executions.assessment.unplaced_records
        )
        .into(),
    );
    Ok(JobsReport {
        context: view.context.clone(),
        sources: view.sources,
        read_complete: view.read_complete,
        native_rows: view.native_rows,
        observed_rows: view.observed_rows,
        entries_limited: view.entries_limited,
        title,
        summary,
        limitations,
        entries,
        executions,
    })
}
/// Native records only. Read completion and native source coverage remain independent.
pub fn execution_projection(read: &EngineFact) -> Result<JobExecutionProjection> {
    validate(read)?;
    read.recorded_runs()?.project(MAX_JOB_EXECUTION_ENTRIES)
}

/// Verify a retained execution receipt against the original native read without projecting timeline text.
pub fn recorded_executions_match(snapshot: &crate::SnapshotDraft, events: &[&crate::ChangeEvent]) -> Result<bool> {
    if events.is_empty() {
        return Ok(true);
    }
    let Ok(Some(read)) = snapshot.jobs_fact() else { return Ok(false) };
    let Some(context) = read.jobs_context() else { return Ok(false) };
    if !read.is_valid_jobs_read() || !snapshot.compare_target_namespace(&context.target).allows_comparison() {
        return Ok(false);
    }
    read.recorded_runs()?.matches_events(events)
}

/// Timeline attachment requires actual original database-namespace agreement; unidentified positives remain in JobsReport.
pub fn execution_events_snapshot(snapshot: &crate::SnapshotDraft) -> Result<Vec<crate::ChangeEvent>> {
    let Some(read) = snapshot.jobs_fact()? else {
        return Ok(vec![]);
    };
    let Some(context) = read.jobs_context() else {
        return Ok(vec![]);
    };
    if !matches!(snapshot.compare_target_namespace(&context.target), culprit_model::time::Comparison::Compatible) {
        return Ok(vec![]);
    }
    execution_projection(read).map(|projection| projection.events)
}

#[cfg(test)]
mod tests;
