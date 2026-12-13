use crate::analysis::views::jobs::executions::{JobsReadDescriptor, reference};
use crate::analysis::views::jobs::invalid;
use crate::{
    JobEntry, JobEntryKind, JobExecution, JobExecutionDiagnostics, JobExecutionIdentity, JobExecutionProjection,
    JobExecutionTime, JobsReport, telemetry::*,
};
use culprit_model::reports::jobs::{JobAcquisitionReference, JobExecutionPlacement, MAX_JOB_EXECUTION_ENTRIES};
use culprit_model::{Result, locate_error};
use culprit_postgres_knowledge::timescale::jobs::evidence::TIMESCALE_JOBS_SOURCE;

pub(crate) mod executions;
use culprit_postgres_knowledge::timescale::jobs::ScheduleEntry;

impl crate::analysis::views::jobs::NativeSchedule for TimescaleJobsSnapshot {
    fn descriptor(&self, read_complete: bool) -> JobsReadDescriptor<'_> {
        let namespace_bytes = serde_json::to_vec(&(
            TIMESCALE_JOBS_SOURCE,
            &self.metadata.extension,
            self.metadata.run_view,
            self.metadata.run_view.and_then(|view| self.metadata.view(view)),
        ))
        .map_err(|_| locate_error!(invalid()));
        JobsReadDescriptor {
            primary_source: TIMESCALE_JOBS_SOURCE,
            context: &self.context,
            sources: &self.sources,
            observations: &self.observations,
            read_complete,
            namespace_bytes,
            collect_entries: Box::new(move |acquisition| {
                let mut out = Vec::new();
                for row in &self.observations {
                    if let Some(entry) = executions::entry(row, acquisition)? {
                        out.push(entry);
                    }
                }
                Ok(out)
            }),
        }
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
    let view =
        snapshot.present(read_complete, max_entries.min(MAX_JOB_EXECUTION_ENTRIES), engine.profile().dialect())?;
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
