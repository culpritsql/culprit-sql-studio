//! Bind SQL Server Agent snapshot observations to the owner's pure report renderer.
use super::{
    JobEntry, JobEntryKind, JobExecutionProjection, JobsReport, MAX_JOB_EXECUTION_ENTRIES, MssqlAgentJobsSnapshot,
    Result, outcome,
};
use crate::facts::MssqlFact;
use culprit_model::locate_error;
use culprit_mssql::agent_jobs::report::{self as owner, AgentEntryKind, AgentEntryPresentation};
use culprit_protocol::own_rows::Lends;

pub(crate) fn explain(
    read: &MssqlAgentJobsSnapshot,
    read_complete: bool,
    max_entries: usize,
    executions: JobExecutionProjection,
) -> Result<JobsReport> {
    if !read.is_valid_read(read_complete) {
        return Err(locate_error!(owner::invalid()));
    }
    let limit = max_entries.min(MAX_JOB_EXECUTION_ENTRIES);
    let snapshot = owner::present_snapshot(
        &read.metadata,
        &read.sources,
        &read.observations,
        (read_complete, limit),
        |row| (row.source.as_str(), row.key.as_str(), Lends::<MssqlFact>::lend(row).and_then(MssqlFact::agent_row)),
        entry,
        outcome,
    )?;
    Ok(JobsReport {
        context: read.context.clone(),
        sources: snapshot.sources,
        read_complete,
        native_rows: snapshot.native_rows,
        observed_rows: snapshot.observed_rows,
        entries_limited: snapshot.entries_limited,
        title: snapshot.presentation.title,
        summary: snapshot.presentation.summary,
        limitations: snapshot.presentation.limitations,
        entries: snapshot.entries,
        executions,
    })
}

fn entry(row: &crate::Observation, presented: AgentEntryPresentation) -> Result<JobEntry> {
    let kind = match presented.kind {
        AgentEntryKind::State => JobEntryKind::State,
        AgentEntryKind::RetainedRun => JobEntryKind::RetainedRun,
        AgentEntryKind::RetainedStep => JobEntryKind::RetainedStep,
        AgentEntryKind::AgentContext => JobEntryKind::AgentContext,
    };
    JobEntry::from_observation(row, kind, presented.job_id, presented.section, presented.metrics)
}
