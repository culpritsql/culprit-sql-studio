//! Native scheduler points and retained run outcomes share one explanation, without historical ownership joins.
use crate::{JobExecutionProjection, JobsReport, facts::EngineFact};
use culprit_model::reports::jobs::MAX_JOB_EXECUTION_ENTRIES;
use culprit_model::{Error, Result, SourceState, coverage::source_outcome, locate_error, message, t};
pub(crate) mod executions;
mod shared;

pub(crate) use shared::bind_contribution;
pub use shared::{published_section, retained_section};

pub(crate) trait NativeSchedule {
    fn executions(&self, read_complete: bool) -> Result<executions::RecordedExecutions<'_>>;
    fn explain(
        &self,
        read_complete: bool,
        maximum: usize,
        executions: JobExecutionProjection,
        engine: culprit_model::engine_access::EngineAccess,
        roster: &culprit_model::Roster,
    ) -> Result<JobsReport>;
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
    let Some(read) = snapshot.jobs_fact() else {
        return Ok(None);
    };
    engine.require_owner(read.engine())?;
    if snapshot.observations.iter().filter(|row| row.body.engine_fact().is_some_and(EngineFact::is_jobs_fact)).count()
        != 1
    {
        return Err(locate_error!(invalid()));
    }
    let (source, _) = read.singleton_envelope().ok_or_else(|| locate_error!(invalid()))?;
    let context = read.jobs_context().ok_or_else(|| locate_error!(invalid()))?;
    let declaration =
        crate::native_spec(engine.resolved()).jobs_declaration().ok_or(culprit_model::EngineRefusal::InvalidSource)?;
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
        let namespace_unknown = match self.namespace {
            culprit_model::time::Comparison::Compatible => false,
            culprit_model::time::Comparison::Incompatible(culprit_model::time::ComparisonReason::UnknownIdentity) => {
                true
            }
            _ => return Err(locate_error!(invalid())),
        };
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
    let (schedule, read_complete) = fact.native_schedule().ok_or_else(|| locate_error!(invalid()))?;
    let executions = schedule.executions(read_complete)?.project(max_entries)?;
    let mut report = schedule.explain(read_complete, max_entries, executions, engine, roster)?;
    culprit_checks::views::jobs::place_executions(
        report.entries.iter_mut().map(|entry| &mut entry.row),
        &report.executions.entries,
    )?;
    report.limitations.push(message!("view.jobs.execution.limit.records").into());
    report.limitations.push(message!("view.jobs.execution.limit.cause").into());
    report.limitations.push(
        message!(
            "view.jobs.execution.limit.placement",
            placed = report.executions.assessment.utc_placed_records,
            unplaced = report.executions.assessment.unplaced_records
        )
        .into(),
    );
    Ok(report)
}
/// Native records only. Read completion and native source coverage remain independent.
pub fn execution_projection(read: &EngineFact) -> Result<JobExecutionProjection> {
    validate(read)?;
    let (schedule, read_complete) = read.native_schedule().ok_or_else(|| locate_error!(invalid()))?;
    schedule.executions(read_complete)?.project(MAX_JOB_EXECUTION_ENTRIES)
}

/// Verify a retained execution receipt against the original native read without projecting timeline text.
pub fn recorded_executions_match(snapshot: &crate::SnapshotDraft, events: &[&crate::ChangeEvent]) -> Result<bool> {
    if events.is_empty() {
        return Ok(true);
    }
    let Some(read) = snapshot.jobs_fact() else { return Ok(false) };
    let Some(context) = read.jobs_context() else { return Ok(false) };
    if !read.is_valid_jobs_read() || !snapshot.compare_target_namespace(&context.target).allows_comparison() {
        return Ok(false);
    }
    let Some((schedule, read_complete)) = read.native_schedule() else { return Ok(false) };
    schedule.executions(read_complete)?.matches_events(events)
}

/// Timeline attachment requires actual original database-namespace agreement; unidentified positives remain in JobsReport.
pub fn execution_events_snapshot(snapshot: &crate::SnapshotDraft) -> Result<Vec<crate::ChangeEvent>> {
    let Some(read) = snapshot.jobs_fact() else {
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

pub(crate) use culprit_check_kit::sections::job_source_outcome as outcome;
#[cfg(test)]
mod tests;
