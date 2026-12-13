use crate::analysis::views::jobs::executions::RecordedExecutions;
use crate::{
    JobEntry, JobEntryKind, JobExecutionDiagnostics, JobExecutionIdentity, JobExecutionProjection, JobExecutionTime,
    JobsReport, telemetry::TimescaleJobsSnapshot,
};
use culprit_model::{Result, reports::jobs::MAX_JOB_EXECUTION_ENTRIES};
use culprit_postgres_knowledge::timescale::jobs::{
    ScheduleEntry,
    evidence::{SchedulerRow, TimescaleJobPoint},
    recorded::RunIdentity,
};

impl crate::analysis::views::jobs::NativeSchedule for TimescaleJobsSnapshot {
    fn executions(&self, read_complete: bool) -> Result<RecordedExecutions<'_>> {
        RecordedExecutions::bind(
            &self.context,
            &self.sources,
            &self.observations,
            read_complete,
            &self.metadata.execution_namespace()?,
            |binding| {
                let Some((_, _, TimescaleJobPoint::Run(point))) = binding.row.scheduler_point() else {
                    return Ok(None);
                };
                Ok(Some(binding.attach(
                    point.recorded_execution()?,
                    |identity| match identity {
                        RunIdentity::History(run) => JobExecutionIdentity::TimescaleHistory(run),
                        RunIdentity::Error(error) => JobExecutionIdentity::TimescaleError(error),
                    },
                    |clock| JobExecutionTime::Utc {
                        started_at: clock.started_at,
                        reported_until: clock.reported_until,
                    },
                    JobExecutionDiagnostics::Postgres,
                )))
            },
        )
    }

    fn explain(
        &self,
        read_complete: bool,
        maximum: usize,
        executions: JobExecutionProjection,
        engine: culprit_model::engine_access::EngineAccess,
        _roster: &culprit_model::Roster,
    ) -> Result<JobsReport> {
        explain_bounded(self, read_complete, maximum, executions, engine)
    }
}

pub(crate) fn explain_bounded(
    snapshot: &TimescaleJobsSnapshot,
    read_complete: bool,
    max_entries: usize,
    executions: JobExecutionProjection,
    engine: culprit_model::engine_access::EngineAccess,
) -> Result<JobsReport> {
    engine.require_owner(snapshot.context.target.engine())?;
    let view = culprit_postgres_knowledge::timescale::jobs::present(
        snapshot,
        read_complete,
        max_entries.min(MAX_JOB_EXECUTION_ENTRIES),
        engine.profile().dialect(),
    )?;
    let entries_limited = view.entries.len() < snapshot.observations.len();
    let entries = view
        .entries
        .into_iter()
        .map(|entry| match entry {
            ScheduleEntry::State(row) => JobEntry { kind: JobEntryKind::State, row },
            ScheduleEntry::Run(row) => JobEntry { kind: JobEntryKind::RetainedRun, row },
            ScheduleEntry::Aggregate(row) => JobEntry { kind: JobEntryKind::ContinuousAggregate, row },
        })
        .collect();
    Ok(JobsReport {
        context: snapshot.context.clone(),
        sources: view.sources,
        read_complete,
        native_rows: snapshot.sources.iter().map(|source| source.records).sum(),
        observed_rows: snapshot.observations.len() as u32,
        entries_limited,
        title: view.title,
        summary: view.summary,
        limitations: view.limitations,
        entries,
        executions,
    })
}
