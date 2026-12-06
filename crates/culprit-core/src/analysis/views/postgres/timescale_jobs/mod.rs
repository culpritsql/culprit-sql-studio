use crate::analysis::views::jobs::executions::{JobsReadDescriptor, reference};
use crate::analysis::views::jobs::invalid;
use crate::{
    JobAcquisitionReference, JobEntry, JobEntryKind, JobExecution, JobExecutionDiagnostics, JobExecutionIdentity,
    JobExecutionLabel, JobExecutionLabelOrigin, JobExecutionPlacement, JobExecutionProjection, JobExecutionStatus,
    JobExecutionTime, JobsReport, MAX_JOB_EXECUTION_ENTRIES, telemetry::*,
};
use culprit_model::{Result, locate_error};

pub(crate) mod executions;
use culprit_postgres_knowledge::timescale::jobs::ScheduleEntry;

pub(crate) fn timescale_status(point: &TimescaleJobRun) -> JobExecutionStatus {
    match point.completed_successfully() {
        Some(false) => JobExecutionStatus::Failed,
        Some(true) => JobExecutionStatus::Succeeded,
        _ => JobExecutionStatus::Unknown,
    }
}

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
        engine: crate::EngineAccess,
        _roster: &crate::Roster,
    ) -> Result<JobsReport> {
        explain_bounded(self, read_complete, maximum, executions, engine)
    }
}

pub(crate) fn explain_bounded(
    snapshot: &TimescaleJobsSnapshot,
    read_complete: bool,
    max_entries: usize,
    executions: JobExecutionProjection,
    engine: crate::EngineAccess,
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
