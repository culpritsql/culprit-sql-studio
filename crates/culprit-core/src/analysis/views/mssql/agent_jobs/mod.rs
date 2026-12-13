use crate::analysis::views::jobs::executions::RecordedExecutions;
use crate::analysis::views::jobs::outcome;
use crate::{
    JobEntry, JobEntryKind, JobExecutionDiagnostics, JobExecutionIdentity, JobExecutionProjection, JobExecutionTime,
    JobsReport, telemetry::MssqlAgentJobsSnapshot,
};
use culprit_model::{Result, reports::jobs::MAX_JOB_EXECUTION_ENTRIES};
use culprit_mssql::agent_jobs::{AgentObservation, AgentRowRef};
use std::collections::BTreeMap;
pub(crate) mod agent;

impl crate::analysis::views::jobs::NativeSchedule for MssqlAgentJobsSnapshot {
    fn executions(&self, read_complete: bool) -> Result<RecordedExecutions<'_>> {
        let window = culprit_mssql::agent_jobs::recorded::qualified_active_bounds(self, read_complete);
        RecordedExecutions::bind(
            &self.context,
            &self.sources,
            &self.observations,
            read_complete,
            &self.metadata.execution_namespace()?,
            |binding| {
                let Some(sample) = binding.row.agent_sample() else { return Ok(None) };
                Ok(match sample.row {
                    AgentRowRef::History(point) => Some(binding.attach(
                        point.recorded_execution(),
                        JobExecutionIdentity::MssqlAgentHistory,
                        JobExecutionTime::MssqlLocal,
                        JobExecutionDiagnostics::Mssql,
                    )),
                    AgentRowRef::Job(point) => point.active_execution(window.as_ref())?.map(|record| {
                        binding.attach(
                            record,
                            JobExecutionIdentity::MssqlAgentActive,
                            JobExecutionTime::MssqlAgentActive,
                            |()| JobExecutionDiagnostics::Unavailable,
                        )
                    }),
                    AgentRowRef::Context(_) | AgentRowRef::Step(_) => None,
                })
            },
        )
    }

    fn explain(
        &self,
        read_complete: bool,
        maximum: usize,
        executions: JobExecutionProjection,
        _engine: culprit_model::engine_access::EngineAccess,
        _roster: &culprit_model::Roster,
    ) -> Result<JobsReport> {
        agent::explain(self, read_complete, maximum, executions)
    }
}
