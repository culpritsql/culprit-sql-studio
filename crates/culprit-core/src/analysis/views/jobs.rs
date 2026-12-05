//! Native scheduler points and retained run outcomes share one explanation, without historical ownership joins.
use crate::{
    JobEntry, JobEntryKind, JobExecutionProjection, JobsReport, MAX_JOB_EXECUTION_ENTRIES, SourceOutcome, SourceState,
    facts::EngineFact, telemetry::*,
};
use culprit_model::{Error, Metric, Result, coverage::source_outcome, locate_error, t};
use std::collections::BTreeMap;
pub(crate) mod executions;
mod shared;

pub(crate) use shared::bind_contribution;
pub use shared::{published_section, retained_section};

pub(crate) trait NativeSchedule {
    fn descriptor(&self, read_complete: bool) -> executions::JobsReadDescriptor<'_>;
    fn explain(
        &self,
        read_complete: bool,
        maximum: usize,
        executions: JobExecutionProjection,
        engine: crate::EngineAccess,
        roster: &crate::Roster,
    ) -> Result<JobsReport>;
}

pub(crate) fn invalid() -> Error {
    Error::invalid(t!("view.jobs.invalid"))
}

pub(crate) struct SnapshotJobsRead<'a> {
    pub(crate) source: &'static str,
    read: &'a EngineFact,
    namespace: crate::Comparison,
    engine: crate::EngineAccess,
    roster: &'a crate::Roster,
}

/// Classify coverage only after checking the original's shape, declaration and owner.
pub(crate) fn snapshot_read<'a>(
    snapshot: &'a crate::SnapshotDraft,
    engine: crate::EngineAccess,
    roster: &'a crate::Roster,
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
    let desc = executions::descriptor(read).ok_or_else(|| locate_error!(invalid()))?;
    let source = desc.primary_source;
    let declaration =
        crate::native_spec(engine.resolved()).jobs_declaration().ok_or(crate::EngineRefusal::InvalidSource)?;
    if !declaration.owns(&engine.id(), source) {
        return Err(crate::EngineRefusal::InvalidSource.into());
    }
    validate(read)?;
    engine.require_owner(desc.context.target.engine())?;
    admit_read(read, engine, roster)?;
    if source_outcome(&snapshot.sources, source).is_some_and(|outcome| outcome.state == SourceState::Unavailable) {
        return Ok(None);
    }
    let namespace = desc.context.target.snapshot_namespace_comparison(snapshot);
    Ok(Some(SnapshotJobsRead { source, read, namespace, engine, roster }))
}

impl SnapshotJobsRead<'_> {
    pub(crate) fn explain(self) -> Result<JobsReport> {
        let namespace_unknown = match self.namespace {
            crate::Comparison::Compatible => false,
            crate::Comparison::Incompatible(crate::ComparisonReason::UnknownIdentity) => true,
            _ => return Err(locate_error!(invalid())),
        };
        let mut report = explain_admitted(self.read, MAX_JOB_EXECUTION_ENTRIES, self.engine, self.roster)?;
        if namespace_unknown {
            for entry in &mut report.entries {
                entry.row.occurred_at = None;
            }
            report.limitations.push(t!("view.observations.limit.namespace"));
        }
        Ok(report)
    }
}

/// Ordinary scans may display independent native positives under unknown identity only with an explicit limit.
/// A known namespace conflict cannot borrow the scan's database; archive explanation remains source-owned.
pub fn explain_snapshot(
    snapshot: &crate::SnapshotDraft,
    engine: crate::EngineAccess,
    roster: &crate::Roster,
) -> Result<Option<JobsReport>> {
    snapshot_read(snapshot, engine, roster)?.map(SnapshotJobsRead::explain).transpose()
}

pub fn explain(fact: &EngineFact, engine: crate::EngineAccess, roster: &crate::Roster) -> Result<JobsReport> {
    explain_bounded(fact, MAX_JOB_EXECUTION_ENTRIES, engine, roster)
}
pub fn explain_bounded(
    fact: &EngineFact,
    max_entries: usize,
    engine: crate::EngineAccess,
    roster: &crate::Roster,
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

fn admit_read(fact: &EngineFact, engine: crate::EngineAccess, roster: &crate::Roster) -> Result<()> {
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
    engine: crate::EngineAccess,
    roster: &crate::Roster,
) -> Result<JobsReport> {
    let executions = executions::project(fact, max_entries)?;
    let (schedule, read_complete) = fact.native_schedule().ok_or_else(|| locate_error!(invalid()))?;
    let mut report = schedule.explain(read_complete, max_entries, executions, engine, roster)?;
    shared::place_executions(&mut report)?;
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
pub fn recorded_executions_match(snapshot: &crate::SnapshotDraft, events: &[&crate::ChangeEvent]) -> Result<bool> {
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
pub fn execution_events_snapshot(snapshot: &crate::SnapshotDraft) -> Result<Vec<crate::ChangeEvent>> {
    let Some(read) = snapshot.jobs_fact() else {
        return Ok(vec![]);
    };
    let Some(desc) = executions::descriptor(read) else {
        return Ok(vec![]);
    };
    if !matches!(desc.context.target.snapshot_namespace_comparison(snapshot), crate::Comparison::Compatible) {
        return Ok(vec![]);
    }
    execution_projection(read).map(|projection| projection.events)
}

pub(crate) fn outcome(source: &StateSourceCoverage, rows: usize, read_complete: bool) -> Result<SourceOutcome> {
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
    Ok(SourceOutcome {
        source: source.source_id()?,
        state: if missing { SourceState::Partial } else { source.state },
        reason: reason.map(crate::LocalizedText::raw),
    })
}
pub(crate) fn entry(
    row: &crate::Observation,
    job_id: &str,
    kind: JobEntryKind,
    title: String,
    explanation: String,
    metrics: Vec<Metric>,
) -> Result<JobEntry> {
    JobEntry::from_observation(
        row,
        kind,
        Some(job_id.into()),
        culprit_model::SectionEntry {
            title: crate::LocalizedText::raw(title),
            explanation: crate::LocalizedText::raw(explanation),
            investigation: vec![crate::message!("view.jobs.investigate").into()],
            verification: vec![crate::message!("view.jobs.verify").into()],
            values: Vec::new(),
        },
        metrics,
    )
}

#[cfg(test)]
mod tests;
