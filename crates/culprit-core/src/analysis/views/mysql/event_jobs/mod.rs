use crate::analysis::views::jobs::executions::{RecordedExecutions, reference};
use crate::analysis::views::jobs::{invalid, outcome};
use crate::{
    JobEntry, JobEntryKind, JobExecution, JobExecutionDiagnostics, JobExecutionIdentity, JobExecutionProjection,
    JobExecutionTime, JobsReport, telemetry::*,
};
use culprit_model::{
    JobExecutionLabel, JobExecutionLabelOrigin, JobExecutionStatus,
    reports::jobs::{JobAcquisitionReference, JobExecutionPlacement, MAX_JOB_EXECUTION_ENTRIES},
};
use culprit_model::{Result, locate_error};
use culprit_mysql_knowledge::jobs::SOURCE as MYSQL_SCHEDULED_EVENTS_SOURCE;

pub(crate) mod executions;
pub(crate) mod mysql_events;

impl crate::analysis::views::jobs::NativeSchedule for MysqlEventsSnapshot {
    fn executions(&self, read_complete: bool) -> Result<RecordedExecutions<'_>> {
        let namespace_bytes = serde_json::to_vec(&(MYSQL_SCHEDULED_EVENTS_SOURCE, self.metadata.layout))
            .map_err(|_| locate_error!(invalid()))?;

        RecordedExecutions::bind(
            &self.context,
            &self.sources,
            &self.observations,
            read_complete,
            &namespace_bytes,
            |row, acquisition| executions::entry(row, acquisition, self.metadata.session_time_zone.as_deref()),
        )
    }

    fn explain(
        &self,
        read_complete: bool,
        maximum: usize,
        executions: JobExecutionProjection,
        engine: culprit_model::engine_access::EngineAccess,
        roster: &culprit_model::Roster,
    ) -> Result<JobsReport> {
        mysql_events::explain(self, read_complete, maximum, executions, engine, roster)
    }
}
