use crate::analysis::views::jobs::executions::RecordedExecutions;
use crate::analysis::views::jobs::outcome;
use crate::{
    JobEntry, JobEntryKind, JobExecutionDiagnostics, JobExecutionIdentity, JobExecutionProjection, JobExecutionTime,
    JobsReport, telemetry::MysqlEventsSnapshot,
};
use culprit_model::{Result, reports::jobs::MAX_JOB_EXECUTION_ENTRIES};
use culprit_mysql_knowledge::jobs::ScheduledEventRecord;
pub(crate) mod mysql_events;

impl crate::analysis::views::jobs::NativeSchedule for MysqlEventsSnapshot {
    fn executions(&self, read_complete: bool) -> Result<RecordedExecutions<'_>> {
        RecordedExecutions::bind(
            &self.context,
            &self.sources,
            &self.observations,
            read_complete,
            &self.metadata.execution_namespace()?,
            |binding| {
                let Some((_, _, point)) = binding.row.scheduled_event() else { return Ok(None) };
                Ok(point.recorded_execution(self.metadata.session_time_zone.as_deref()).map(|record| {
                    binding.attach(record, JobExecutionIdentity::MysqlLastStart, JobExecutionTime::EventLocal, |()| {
                        JobExecutionDiagnostics::Unavailable
                    })
                }))
            },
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
