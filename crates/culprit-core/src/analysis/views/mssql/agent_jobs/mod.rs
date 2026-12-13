use crate::analysis::views::jobs::executions::{JobsReadDescriptor, reference};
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
    fn descriptor(&self, read_complete: bool) -> JobsReadDescriptor<'_> {
        let namespace_bytes =
            serde_json::to_vec(&(MSSQL_AGENT_JOBS_SOURCE, self.metadata.capability(MssqlAgentObject::History)))
                .map_err(|_| locate_error!(invalid()));
        JobsReadDescriptor {
            primary_source: MSSQL_AGENT_JOBS_SOURCE,
            context: &self.context,
            sources: &self.sources,
            observations: &self.observations,
            read_complete,
            namespace_bytes,
            collect_entries: Box::new(move |acquisition| {
                let qualified = executions::qualified_active_bounds(self, read_complete);
                let mut out = Vec::new();
                for row in &self.observations {
                    if let Some(entry) = executions::entry(row, acquisition, qualified.as_ref())? {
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
        _engine: culprit_model::engine_access::EngineAccess,
        _roster: &culprit_model::Roster,
    ) -> Result<JobsReport> {
        agent::explain(self, read_complete, maximum, executions)
    }
}
