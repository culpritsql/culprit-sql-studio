use crate::analysis::views::jobs::executions::{JobsReadDescriptor, reference};
use crate::analysis::views::jobs::{invalid, outcome};
use crate::{
    JobAcquisitionReference, JobEntry, JobEntryKind, JobExecution, JobExecutionDiagnostics, JobExecutionIdentity,
    JobExecutionLabel, JobExecutionLabelOrigin, JobExecutionPlacement, JobExecutionProjection, JobExecutionStatus,
    JobExecutionTime, JobsReport, MAX_JOB_EXECUTION_ENTRIES, SourceState, telemetry::*,
};
use culprit_model::{Result, locate_error, t};

pub(crate) mod executions;
pub(crate) mod mysql_events;

impl crate::analysis::views::jobs::NativeSchedule for MysqlEventsSnapshot {
    fn descriptor(&self, read_complete: bool) -> JobsReadDescriptor<'_> {
        let namespace_bytes = serde_json::to_vec(&(MYSQL_SCHEDULED_EVENTS_SOURCE, self.metadata.layout))
            .map_err(|_| locate_error!(invalid()));
        JobsReadDescriptor {
            primary_source: MYSQL_SCHEDULED_EVENTS_SOURCE,
            context: &self.context,
            sources: &self.sources,
            observations: &self.observations,
            read_complete,
            namespace_bytes,
            collect_entries: Box::new(move |acquisition| {
                let mut out = Vec::new();
                for row in &self.observations {
                    if let Some(entry) =
                        executions::entry(row, acquisition, self.metadata.session_time_zone.as_deref())?
                    {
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
        roster: &crate::Roster,
    ) -> Result<JobsReport> {
        mysql_events::explain(self, read_complete, maximum, executions, engine, roster)
    }
}
