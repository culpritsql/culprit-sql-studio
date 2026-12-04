use crate::analysis::views::jobs::executions::{JobsReadDescriptor, reference};
use crate::analysis::views::jobs::{invalid, outcome};
use crate::{
    JobAcquisitionReference, JobEntry, JobEntryKind, JobExecution, JobExecutionDiagnostics, JobExecutionIdentity,
    JobExecutionLabel, JobExecutionLabelOrigin, JobExecutionPlacement, JobExecutionProjection, JobExecutionStatus,
    JobExecutionTime, JobsReport, MAX_JOB_EXECUTION_ENTRIES,
    facts::{EngineFact, MssqlFact},
    telemetry::*,
};
use culprit_model::{Error, Metric, Result, format, locate_error, t};
use std::collections::BTreeMap;

pub(crate) mod agent;
pub(crate) mod executions;

pub(crate) fn descriptor(fact: &EngineFact) -> Option<JobsReadDescriptor<'_>> {
    let EngineFact::Mssql(MssqlFact::AgentJobs { snapshot, read_complete }) = fact else {
        return None;
    };
    let read_complete = *read_complete;
    let namespace_bytes =
        serde_json::to_vec(&(MSSQL_AGENT_JOBS_SOURCE, snapshot.metadata.capability(MssqlAgentObject::History)))
            .map_err(|_| locate_error!(invalid()));
    Some(JobsReadDescriptor {
        primary_source: MSSQL_AGENT_JOBS_SOURCE,
        context: &snapshot.context,
        sources: &snapshot.sources,
        observations: &snapshot.observations,
        read_complete,
        namespace_bytes,
        collect_entries: Box::new(move |acquisition| {
            let qualified = executions::qualified_active_bounds(snapshot, read_complete);
            let mut out = Vec::new();
            for row in &snapshot.observations {
                if let Some(entry) = executions::entry(row, acquisition, qualified.as_ref())? {
                    out.push(entry);
                }
            }
            Ok(out)
        }),
    })
}

pub(crate) fn try_explain(
    fact: &EngineFact,
    max_entries: usize,
    executions: &JobExecutionProjection,
) -> Option<Result<JobsReport>> {
    let EngineFact::Mssql(MssqlFact::AgentJobs { snapshot, read_complete }) = fact else {
        return None;
    };
    Some(agent::explain(snapshot, *read_complete, max_entries, executions.clone()))
}
