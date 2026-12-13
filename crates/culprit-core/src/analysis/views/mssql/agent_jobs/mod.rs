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
use culprit_mssql::agent_jobs::{JOBS as MSSQL_AGENT_JOBS_SOURCE, MssqlAgentObject};
use std::collections::BTreeMap;

pub(crate) mod agent;
pub(crate) mod executions;

impl crate::analysis::views::jobs::NativeSchedule for MssqlAgentJobsSnapshot {
    fn executions(&self, read_complete: bool) -> Result<RecordedExecutions<'_>> {
        let namespace_bytes =
            serde_json::to_vec(&(MSSQL_AGENT_JOBS_SOURCE, self.metadata.capability(MssqlAgentObject::History)))
                .map_err(|_| locate_error!(invalid()))?;
        let qualified = executions::qualified_active_bounds(self, read_complete);
        RecordedExecutions::bind(
            &self.context,
            &self.sources,
            &self.observations,
            read_complete,
            &namespace_bytes,
            |row, acquisition| executions::entry(row, acquisition, qualified.as_ref()),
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
